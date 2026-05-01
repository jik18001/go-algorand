package fuzzer

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	osSignal "os/signal"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/logging"
)

const (
	agreementFuzzerInspectorEnv     = "AGREEMENT_FUZZER_INSPECTOR"
	agreementFuzzerInspectorAddrEnv = "AGREEMENT_FUZZER_INSPECTOR_ADDR"
	agreementFuzzerInspectorAddr    = "127.0.0.1:8123"
	agreementFuzzerInactivityTicks  = 100
)

type inspectorSpec struct {
	FileName    string          `json:"fileName"`
	FilePath    string          `json:"filePath"`
	RawJSON     string          `json:"rawJSON"`
	FuzzerName  string          `json:"fuzzerName"`
	NodesCount  int             `json:"nodesCount"`
	LogLevel    int             `json:"logLevel"`
	Validator   ValidatorConfig `json:"validator"`
	FilterNames []string        `json:"filterNames"`
}

type inspectorInitialization struct {
	RuntimeFuzzerName  string                   `json:"runtimeFuzzerName"`
	TickGranularity    string                   `json:"tickGranularity"`
	AccelerateClock    bool                     `json:"accelerateClock"`
	DisableTraces      bool                     `json:"disableTraces"`
	BlockValidatorType string                   `json:"blockValidatorType"`
	Accounts           []inspectorAccount       `json:"accounts"`
	AgreementNodes     []inspectorAgreementNode `json:"agreementNodes"`
}

type inspectorAccount struct {
	NodeID      int    `json:"nodeID"`
	Address     string `json:"address"`
	Status      string `json:"status"`
	Stake       uint64 `json:"stake"`
	FirstValid  uint64 `json:"firstValid"`
	LastValid   uint64 `json:"lastValid"`
	VoteID      string `json:"voteID"`
	SelectionID string `json:"selectionID"`
}

type inspectorAgreementNode struct {
	NodeID             int    `json:"nodeID"`
	LedgerNextRound    uint64 `json:"ledgerNextRound"`
	LocalCadaverTarget uint64 `json:"localCadaverTarget"`
	ClockType          string `json:"clockType"`
	NetworkFacadeType  string `json:"networkFacadeType"`
	AccessorConfigured bool   `json:"accessorConfigured"`
	TracerFilename     string `json:"tracerFilename"`
}

type inspectorRunResult struct {
	StartLowRound               uint64              `json:"startLowRound"`
	StartHighRound              uint64              `json:"startHighRound"`
	PreRecoveryLowRound         uint64              `json:"preRecoveryLowRound"`
	PreRecoveryHighRound        uint64              `json:"preRecoveryHighRound"`
	PostRecoveryLowRound        uint64              `json:"postRecoveryLowRound"`
	PostRecoveryHighRound       uint64              `json:"postRecoveryHighRound"`
	NetworkStalled              bool                `json:"networkStalled"`
	BenignPreRecoveryLowRound   uint64              `json:"benignPreRecoveryLowRound"`
	BenignPreRecoveryHighRound  uint64              `json:"benignPreRecoveryHighRound"`
	BenignPostRecoveryLowRound  uint64              `json:"benignPostRecoveryLowRound"`
	BenignPostRecoveryHighRound uint64              `json:"benignPostRecoveryHighRound"`
	BenignBaselineStalled       bool                `json:"benignBaselineStalled"`
	PreRecoveryRoundStats       inspectorRoundStats `json:"preRecoveryRoundStats"`
	PostRecoveryRoundStats      inspectorRoundStats `json:"postRecoveryRoundStats"`
	Traffic                     inspectorTraffic    `json:"traffic"`
}

type inspectorRoundStats struct {
	NoCommittedRounds  bool                `json:"noCommittedRounds"`
	NoProgress         bool                `json:"noProgress"`
	InspectedRounds    []uint64            `json:"inspectedRounds"`
	NoAgreementRounds  []uint64            `json:"noAgreementRounds"`
	MissingRounds      []uint64            `json:"missingRounds"`
	ConflictingRounds  []uint64            `json:"conflictingRounds"`
	ConflictingDigests map[string][]string `json:"conflictingDigests"`
}

type inspectorTraffic struct {
	TotalSent          inspectorTrafficMetric `json:"totalSent"`
	TotalReceived      inspectorTrafficMetric `json:"totalReceived"`
	IncomingDuplicates inspectorTrafficMetric `json:"incomingDuplicates"`
	Nodes              []inspectorTrafficNode `json:"nodes"`
}

type inspectorTrafficNode struct {
	NodeID             int                    `json:"nodeID"`
	TotalSent          inspectorTrafficMetric `json:"totalSent"`
	TotalReceived      inspectorTrafficMetric `json:"totalReceived"`
	IncomingDuplicates inspectorTrafficMetric `json:"incomingDuplicates"`
}

type inspectorTrafficMetric struct {
	Count int `json:"count"`
	Bytes int `json:"bytes"`
}

type inspectorCheck struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Applies     bool   `json:"applies"`
	Passed      bool   `json:"passed"`
	Actual      string `json:"actual"`
	Expected    string `json:"expected"`
}

type inspectorValidation struct {
	NetworkRunTicks     int              `json:"networkRunTicks"`
	NetworkRecoverTicks int              `json:"networkRecoverTicks"`
	InactivityTicks     int              `json:"inactivityTicks"`
	Checks              []inspectorCheck `json:"checks"`
}

type inspectorReport struct {
	GeneratedAt    time.Time               `json:"generatedAt"`
	Spec           inspectorSpec           `json:"spec"`
	Initialization inspectorInitialization `json:"initialization"`
	RunResult      inspectorRunResult      `json:"runResult"`
	Validation     inspectorValidation     `json:"validation"`
	Passed         bool                    `json:"passed"`
}

type highestPriorityInspectorReport struct {
	GeneratedAt    time.Time                        `json:"generatedAt"`
	Spec           inspectorSpec                    `json:"spec"`
	Initialization inspectorInitialization          `json:"initialization"`
	RunResult      inspectorRunResult               `json:"runResult"`
	Validation     inspectorValidation              `json:"validation"`
	Attack         highestPriorityInspectorSnapshot `json:"attack"`
	Ledger         inspectorLedgerState             `json:"ledger"`
	Passed         bool                             `json:"passed"`
}

type inspectorLedgerState struct {
	NodeIDs []int                  `json:"nodeIDs"`
	Rounds  []inspectorLedgerRound `json:"rounds"`
}

type inspectorLedgerRound struct {
	Round  uint64                `json:"round"`
	Phase  string                `json:"phase"`
	Status string                `json:"status"`
	Cells  []inspectorLedgerCell `json:"cells"`
}

type inspectorLedgerCell struct {
	NodeID   int    `json:"nodeID"`
	Present  bool   `json:"present"`
	Digest   string `json:"digest"`
	Proposer string `json:"proposer"`
}

type inspectorRunStatus struct {
	Running   bool      `json:"running"`
	Name      string    `json:"name,omitempty"`
	Phase     string    `json:"phase,omitempty"`
	StartedAt time.Time `json:"startedAt,omitempty"`
}

type inspectorServer struct {
	mu      sync.Mutex
	specs   map[string]inspectorSpec
	running inspectorRunStatus
}

type advancedConfigSpec struct {
	FileName                string
	FuzzerName              string
	NodesCount              int
	AttackMode              string
	ProposalTargetSelection string
	DeadlineAware           bool
	GlobalCommOverheadTicks int
	DeliveryTargetSelection string
	DecisionWindowTicks     int
	QuorumSize              int
	NetworkRunTicks         int
	NetworkRecoverTicks     int
	LogLevel                int
}

type generatedAdvancedFuzzerConfig struct {
	FuzzerName string                          `json:"FuzzerName"`
	NodesCount int                             `json:"NodesCount"`
	Filters    []generatedAdvancedFilterConfig `json:"Filters"`
	Validator  ValidatorConfig                 `json:"Validator"`
	LogLevel   int                             `json:"LogLevel"`
}

type generatedAdvancedFilterConfig struct {
	Name                    string `json:"Name"`
	ProposalTargetSelection string `json:"ProposalTargetSelection"`
	AttackMode              string `json:"AttackMode"`
	DeadlineAware           bool   `json:"DeadlineAware"`
	GlobalCommOverheadTicks int    `json:"GlobalCommOverheadTicks"`
	DeliveryTargetSelection string `json:"DeliveryTargetSelection"`
	DecisionWindowTicks     int    `json:"DecisionWindowTicks"`
	QuorumSize              int    `json:"QuorumSize"`
}

var generatedAdvancedConfigFixtures = []advancedConfigSpec{
	{
		FileName:                "highest_priority_proposal_freeze_split_test.json",
		FuzzerName:              "highestPriorityProposalFreezeSplit",
		AttackMode:              attackModePartialDelivery,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 3,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     2,
		QuorumSize:              0,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "highest_priority_proposer_equivocation_delayed_quorum_test.json",
		FuzzerName:              "highestPriorityProposerEquivocationDelayedQuorum",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 10,
		DeliveryTargetSelection: deliveryTargetSelectionThreshold,
		DecisionWindowTicks:     2,
		QuorumSize:              8,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "highest_priority_proposer_equivocation_delayed_split_test.json",
		FuzzerName:              "highestPriorityProposerEquivocationDelayedSplit",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 10,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     2,
		QuorumSize:              0,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "highest_priority_proposer_equivocation_no_delay_global_delay_test.json",
		FuzzerName:              "highestPriorityProposerEquivocationNoDelayGlobalDelay",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           false,
		GlobalCommOverheadTicks: 3,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     2,
		QuorumSize:              0,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "highest_priority_proposer_equivocation_no_delay_test.json",
		FuzzerName:              "highestPriorityProposerEquivocationNoDelay",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           false,
		GlobalCommOverheadTicks: 0,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     2,
		QuorumSize:              0,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "lowest_priority_proposer_equivocation_delayed_split_test.json",
		FuzzerName:              "lowestPriorityProposerEquivocationDelayedSplit",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: priorityModeLowest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 10,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     2,
		QuorumSize:              0,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "proposer_equivocation_delayed_test.json",
		FuzzerName:              "proposerEquivocationDelayed",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: proposalTargetSelectionAll,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 10,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     0,
		QuorumSize:              0,
		NetworkRunTicks:         320,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "proposer_equivocation_quorum_delayed_test.json",
		FuzzerName:              "proposerEquivocationQuorumDelayed",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: proposalTargetSelectionAll,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 10,
		DeliveryTargetSelection: deliveryTargetSelectionThreshold,
		DecisionWindowTicks:     0,
		QuorumSize:              8,
		NetworkRunTicks:         140,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
	{
		FileName:                "proposer_equivocation_test.json",
		FuzzerName:              "proposerEquivocation",
		AttackMode:              attackModeEquivocate,
		ProposalTargetSelection: proposalTargetSelectionAll,
		DeadlineAware:           false,
		GlobalCommOverheadTicks: 0,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     0,
		QuorumSize:              0,
		NetworkRunTicks:         100,
		NetworkRecoverTicks:     100,
		NodesCount:              10,
		LogLevel:                4,
	},
}

func TestGeneratedAdvancedConfigFixtures(t *testing.T) {
	expectedFiles := make(map[string]struct{})
	for _, spec := range generatedAdvancedConfigFixtures {
		expectedFiles[spec.FileName] = struct{}{}
		t.Run(spec.FileName, func(t *testing.T) {
			config, err := buildAdvancedConfigFromSpec(spec)
			if err != nil {
				t.Fatalf("build generated config: %v", err)
			}
			expected, err := json.MarshalIndent(config, "", "  ")
			if err != nil {
				t.Fatalf("marshal generated config: %v", err)
			}
			expected = append(expected, '\n')
			path := filepath.Join("testdata", spec.FileName)
			actual, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read generated fixture: %v", err)
			}
			if string(actual) != string(expected) {
				t.Fatalf("%s is not generated from advanced configurator\nexpected:\n%s\nactual:\n%s", spec.FileName, expected, actual)
			}
		})
	}

	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load inspector specs: %v", err)
	}
	for _, spec := range specs {
		if !hasFilterName(spec.FilterNames, configurableProposerEquivocationFilterName) {
			continue
		}
		if _, ok := expectedFiles[spec.FileName]; !ok {
			t.Fatalf("%s uses %s but is not generated by generatedAdvancedConfigFixtures", spec.FileName, configurableProposerEquivocationFilterName)
		}
	}
}

func TestAgreementFuzzerInspectorSnapshot(t *testing.T) {
	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load specs: %v", err)
	}
	spec, ok := specs["trivial_test.json"]
	if !ok {
		t.Fatalf("missing trivial_test.json")
	}
	report, err := runInspectorSpec(spec, nil)
	if err != nil {
		t.Fatalf("run inspector spec: %v", err)
	}
	if report.Spec.FuzzerName == "" {
		t.Fatalf("expected fuzzer name")
	}
	if len(report.Initialization.Accounts) != report.Spec.NodesCount {
		t.Fatalf("expected %d accounts, got %d", report.Spec.NodesCount, len(report.Initialization.Accounts))
	}
	if len(report.Validation.Checks) == 0 {
		t.Fatalf("expected validation checks")
	}
}

func TestHighestPriorityInspectorSnapshot(t *testing.T) {
	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load specs: %v", err)
	}
	spec, ok := specs["highest_priority_proposer_equivocation_delayed_split_test.json"]
	if !ok {
		t.Fatalf("missing highest priority split test json")
	}
	report, err := runHighestPriorityInspectorSpec(spec, nil)
	if err != nil {
		t.Fatalf("run highest priority inspector spec: %v", err)
	}
	if !report.Attack.Enabled {
		t.Fatalf("expected highest priority attack snapshot")
	}
	if report.Initialization.AccelerateClock {
		t.Fatalf("expected custom priority attack inspector to disable accelerated clock")
	}
	hasSoftVoteTargets := false
	for _, round := range report.Attack.Rounds {
		if len(round.SoftVoteTargets) > 0 {
			hasSoftVoteTargets = true
			if len(round.SoftVoteTargets) != report.Spec.NodesCount {
				t.Fatalf("expected recorded proposal views for %d nodes in round %d/%d, got %d", report.Spec.NodesCount, round.Round, round.Period, len(round.SoftVoteTargets))
			}
			break
		}
	}
	if !hasSoftVoteTargets {
		t.Fatalf("expected at least one recorded soft vote target")
	}
	hasFrozenTargets := false
	for _, round := range report.Attack.Rounds {
		if len(round.FrozenTargets) > 0 {
			hasFrozenTargets = true
			if len(round.FrozenTargets) != report.Spec.NodesCount {
				t.Fatalf("expected frozen targets for %d nodes in round %d/%d, got %d", report.Spec.NodesCount, round.Round, round.Period, len(round.FrozenTargets))
			}
			break
		}
	}
	if !hasFrozenTargets {
		t.Fatalf("expected at least one recorded frozen target")
	}
}

func TestHighestPriorityNoDelayInspectorSplitsFrozenTargets(t *testing.T) {
	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load specs: %v", err)
	}
	spec, ok := specs["highest_priority_proposer_equivocation_no_delay_test.json"]
	if !ok {
		t.Fatalf("missing highest priority no-delay test json")
	}
	report, err := runHighestPriorityInspectorSpec(spec, nil)
	if err != nil {
		t.Fatalf("run highest priority no-delay inspector spec: %v", err)
	}

	for _, round := range report.Attack.Rounds {
		if len(round.SoftVoteTargets) != report.Spec.NodesCount || len(round.FrozenTargets) != report.Spec.NodesCount {
			continue
		}
		viewBranches := make(map[string]struct{})
		for _, target := range round.SoftVoteTargets {
			viewBranches[target.ProposalBranch] = struct{}{}
		}
		if len(viewBranches) < 2 {
			continue
		}
		frozenDigests := make(map[string]struct{})
		for _, target := range round.FrozenTargets {
			frozenDigests[target.ProposalDigest] = struct{}{}
		}
		if len(frozenDigests) < 2 {
			t.Fatalf("round %d/%d should show split frozen targets when proposal votes are split, got %d", round.Round, round.Period, len(frozenDigests))
		}
		return
	}
	t.Fatalf("expected a no-delay round with split proposal views and all-node frozen target telemetry")
}

func TestHighestPriorityNoDelayGlobalDelaySplitsFrozenTargets(t *testing.T) {
	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load specs: %v", err)
	}
	spec, ok := specs["highest_priority_proposer_equivocation_no_delay_global_delay_test.json"]
	if !ok {
		t.Fatalf("missing highest priority no-delay global-delay test json")
	}
	report, err := runHighestPriorityInspectorSpec(spec, nil)
	if err != nil {
		t.Fatalf("run highest priority no-delay global-delay inspector spec: %v", err)
	}

	for _, round := range report.Attack.Rounds {
		if len(round.FrozenTargets) != report.Spec.NodesCount {
			continue
		}
		frozenBranches := make(map[string]int)
		for _, target := range round.FrozenTargets {
			if target.Matched {
				frozenBranches[target.ProposalBranch]++
			}
		}
		if frozenBranches[priorityBranchOriginal] > 0 && frozenBranches[priorityBranchAlternate] > 0 {
			return
		}
	}
	t.Fatalf("expected a global-delay no-delay attack round with frozen targets split between original and alternate branches")
}

func TestHighestPriorityProposalFreezeSplitInspector(t *testing.T) {
	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load specs: %v", err)
	}
	spec, ok := specs["highest_priority_proposal_freeze_split_test.json"]
	if !ok {
		t.Fatalf("missing highest priority proposal freeze split test json")
	}
	report, err := runHighestPriorityInspectorSpec(spec, nil)
	if err != nil {
		t.Fatalf("run highest priority proposal freeze split inspector spec: %v", err)
	}

	foundFrozenTargets := false
	for _, round := range report.Attack.Rounds {
		if len(round.FrozenTargets) == 0 {
			continue
		}
		foundFrozenTargets = true
		for _, target := range round.FrozenTargets {
			if !target.Matched {
				t.Fatalf("expected frozen target digest to match an observed proposer in round %d/%d: %+v", round.Round, round.Period, target)
			}
		}
	}
	if !foundFrozenTargets {
		t.Fatalf("expected proposal freeze telemetry")
	}
}

func TestHighestPriorityRunAcceptsGeneratedConfigBody(t *testing.T) {
	config, err := buildAdvancedConfigFromSpec(advancedConfigSpec{
		FuzzerName:              "generatedPriorityInspectorSmoke",
		AttackMode:              attackModePartialDelivery,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 1,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     1,
		QuorumSize:              0,
		NetworkRunTicks:         0,
		NetworkRecoverTicks:     0,
		NodesCount:              4,
		LogLevel:                4,
	})
	if err != nil {
		t.Fatalf("build generated config: %v", err)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatalf("marshal generated config: %v", err)
	}

	server := &inspectorServer{specs: map[string]inspectorSpec{}}
	req := httptest.NewRequest(http.MethodPost, "/api/advanced-run?generated=true", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()

	server.handleHighestPriorityRun(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected generated config run to succeed, got %d: %s", resp.Code, resp.Body.String())
	}
	var report highestPriorityInspectorReport
	if err := json.Unmarshal(resp.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Spec.FileName != "generated_config.json" {
		t.Fatalf("expected synthetic generated spec, got %q", report.Spec.FileName)
	}
	if report.Spec.FuzzerName != config.FuzzerName {
		t.Fatalf("expected fuzzer name %q, got %q", config.FuzzerName, report.Spec.FuzzerName)
	}
}

func TestAdvancedConfigDerivesQuorumFromNodeCount(t *testing.T) {
	config, err := buildAdvancedConfigFromSpec(advancedConfigSpec{
		AttackMode:              attackModePartialDelivery,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 4,
		DeliveryTargetSelection: deliveryTargetSelectionThreshold,
		DecisionWindowTicks:     2,
		QuorumSize:              99,
		NetworkRunTicks:         160,
		NetworkRecoverTicks:     160,
		NodesCount:              13,
		LogLevel:                4,
	})
	if err != nil {
		t.Fatalf("build generated config: %v", err)
	}
	if len(config.Filters) != 1 {
		t.Fatalf("expected one filter, got %d", len(config.Filters))
	}
	if config.Filters[0].QuorumSize != 11 {
		t.Fatalf("expected quorum size derived from consensus threshold, got %d", config.Filters[0].QuorumSize)
	}
}

func TestAdvancedConfigPopulatesQuorumForSplitDelivery(t *testing.T) {
	config, err := buildAdvancedConfigFromSpec(advancedConfigSpec{
		AttackMode:              attackModePartialDelivery,
		ProposalTargetSelection: priorityModeHighest,
		DeadlineAware:           true,
		GlobalCommOverheadTicks: 1,
		DeliveryTargetSelection: "50%",
		DecisionWindowTicks:     2,
		NodesCount:              10,
		NetworkRunTicks:         160,
		NetworkRecoverTicks:     160,
		LogLevel:                4,
	})
	if err != nil {
		t.Fatalf("build generated config: %v", err)
	}
	if len(config.Filters) != 1 {
		t.Fatalf("expected one filter, got %d", len(config.Filters))
	}
	if config.Filters[0].QuorumSize != 8 {
		t.Fatalf("expected split delivery config to still report consensus quorum size, got %d", config.Filters[0].QuorumSize)
	}
}

func TestGeneratedAdvancedConfigNameMatchesAttackMode(t *testing.T) {
	partialDeliveryName := generatedAdvancedConfigName(attackModePartialDelivery, priorityModeHighest, "50%", true, 1)
	if !strings.Contains(partialDeliveryName, "PartialDelivery") {
		t.Fatalf("expected partial-delivery generated name to describe partial delivery, got %q", partialDeliveryName)
	}
	if strings.Contains(strings.ToLower(partialDeliveryName), "equivocation") {
		t.Fatalf("expected partial-delivery generated name not to mention equivocation, got %q", partialDeliveryName)
	}
	if strings.Contains(partialDeliveryName, "%") || strings.Contains(partialDeliveryName, "-") {
		t.Fatalf("expected generated name to be sanitized, got %q", partialDeliveryName)
	}

	equivocationName := generatedAdvancedConfigName(attackModeEquivocate, priorityModeHighest, "50%", true, 1)
	if !strings.Contains(equivocationName, "Equivocation") {
		t.Fatalf("expected equivocation generated name to describe equivocation, got %q", equivocationName)
	}
}

func isPriorityAttackSpec(spec inspectorSpec) bool {
	return hasFilterName(spec.FilterNames, configurableProposerEquivocationFilterName) ||
		hasFilterName(spec.FilterNames, "AdvancedPriorityProposerEquivocationDelayFilter") ||
		hasFilterName(spec.FilterNames, "AdvancedPriorityProposerEquivocationFilter")
}

func TestAgreementFuzzerInspectorServer(t *testing.T) {
	if os.Getenv(agreementFuzzerInspectorEnv) != "1" {
		t.Skip("set AGREEMENT_FUZZER_INSPECTOR=1 to run the localhost inspector")
	}

	specs, err := loadInspectorSpecs()
	if err != nil {
		t.Fatalf("load specs: %v", err)
	}
	server := &inspectorServer{specs: specs}
	addr := os.Getenv(agreementFuzzerInspectorAddrEnv)
	if addr == "" {
		addr = agreementFuzzerInspectorAddr
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen on %s: %v", addr, err)
	}
	defer listener.Close()

	httpServer := &http.Server{
		Handler:      server.routes(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 10 * time.Minute,
	}

	ctx, stop := osSignal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	t.Logf("Agreement fuzzer inspector listening at http://%s", listener.Addr().String())
	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("serve inspector: %v", err)
	}
}

func (s *inspectorServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/advanced", s.handleHighestPriorityIndex)
	mux.HandleFunc("/highest-priority", s.handleHighestPriorityIndex)
	mux.HandleFunc("/api/fuzzers", s.handleFuzzers)
	mux.HandleFunc("/api/advanced-fuzzers", s.handleHighestPriorityFuzzers)
	mux.HandleFunc("/api/highest-priority-fuzzers", s.handleHighestPriorityFuzzers)
	mux.HandleFunc("/api/advanced-config", s.handleAdvancedConfig)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/run", s.handleRun)
	mux.HandleFunc("/api/advanced-run", s.handleHighestPriorityRun)
	mux.HandleFunc("/api/highest-priority-run", s.handleHighestPriorityRun)
	return mux
}

func (s *inspectorServer) handleIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = inspectorPage.Execute(w, nil)
}

func (s *inspectorServer) handleHighestPriorityIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = highestPriorityInspectorPage.Execute(w, nil)
}

func (s *inspectorServer) handleFuzzers(w http.ResponseWriter, _ *http.Request) {
	items := make([]inspectorSpec, 0, len(s.specs))
	for _, spec := range s.specs {
		items = append(items, spec)
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].FileName < items[j].FileName
	})
	writeJSON(w, http.StatusOK, items)
}

func (s *inspectorServer) handleHighestPriorityFuzzers(w http.ResponseWriter, _ *http.Request) {
	items := make([]inspectorSpec, 0, len(s.specs))
	for _, spec := range s.specs {
		if !isPriorityAttackSpec(spec) {
			continue
		}
		items = append(items, spec)
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].FileName < items[j].FileName
	})
	writeJSON(w, http.StatusOK, items)
}

func (s *inspectorServer) handleAdvancedConfig(w http.ResponseWriter, r *http.Request) {
	config, err := buildAdvancedConfig(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, config)
}

func (s *inspectorServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	status := s.running
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, status)
}

func (s *inspectorServer) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	name := r.URL.Query().Get("name")
	spec, ok := s.specs[name]
	if !ok {
		http.Error(w, fmt.Sprintf("unknown fuzzer %q", name), http.StatusNotFound)
		return
	}

	s.mu.Lock()
	if s.running.Running {
		current := s.running
		s.mu.Unlock()
		http.Error(w, fmt.Sprintf("inspector already running %s (%s)", current.Name, current.Phase), http.StatusConflict)
		return
	}
	s.running = inspectorRunStatus{
		Running:   true,
		Name:      name,
		Phase:     "Starting",
		StartedAt: time.Now(),
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.running = inspectorRunStatus{}
		s.mu.Unlock()
	}()

	report, err := runInspectorSpec(spec, func(phase string) {
		s.mu.Lock()
		if s.running.Running && s.running.Name == name {
			s.running.Phase = phase
		}
		s.mu.Unlock()
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *inspectorServer) handleHighestPriorityRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	name, spec, err := s.highestPriorityRunSpec(w, r)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errInspectorSpecNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	if !isPriorityAttackSpec(spec) {
		http.Error(w, fmt.Sprintf("fuzzer %q does not use a priority proposer equivocation filter", name), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if s.running.Running {
		current := s.running
		s.mu.Unlock()
		http.Error(w, fmt.Sprintf("inspector already running %s (%s)", current.Name, current.Phase), http.StatusConflict)
		return
	}
	s.running = inspectorRunStatus{
		Running:   true,
		Name:      name,
		Phase:     "Starting",
		StartedAt: time.Now(),
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.running = inspectorRunStatus{}
		s.mu.Unlock()
	}()

	report, err := runHighestPriorityInspectorSpec(spec, func(phase string) {
		s.mu.Lock()
		if s.running.Running && s.running.Name == name {
			s.running.Phase = phase
		}
		s.mu.Unlock()
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

var errInspectorSpecNotFound = errors.New("inspector spec not found")

func (s *inspectorServer) highestPriorityRunSpec(w http.ResponseWriter, r *http.Request) (string, inspectorSpec, error) {
	if r.URL.Query().Get("generated") == "true" {
		rawBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			return "", inspectorSpec{}, fmt.Errorf("read generated config: %w", err)
		}
		spec, err := inspectorSpecFromRawConfig("generated_config.json", "generated", rawBytes)
		if err != nil {
			return "", inspectorSpec{}, err
		}
		name := "generated:" + spec.FuzzerName
		return name, spec, nil
	}

	name := r.URL.Query().Get("name")
	spec, ok := s.specs[name]
	if !ok {
		return name, inspectorSpec{}, fmt.Errorf("%w: unknown fuzzer %q", errInspectorSpecNotFound, name)
	}
	return name, spec, nil
}

func loadInspectorSpecs() (map[string]inspectorSpec, error) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*.json"))
	if err != nil {
		return nil, err
	}

	specs := make(map[string]inspectorSpec, len(paths))
	for _, path := range paths {
		rawBytes, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		spec, err := inspectorSpecFromRawConfig(filepath.Base(path), filepath.ToSlash(path), rawBytes)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
		specs[filepath.Base(path)] = spec
	}
	return specs, nil
}

func inspectorSpecFromRawConfig(fileName, filePath string, rawBytes []byte) (inspectorSpec, error) {
	if len(strings.TrimSpace(string(rawBytes))) == 0 {
		return inspectorSpec{}, errors.New("generated config body is empty")
	}
	var file FuzzerTestFile
	if err := json.Unmarshal(rawBytes, &file); err != nil {
		return inspectorSpec{}, err
	}
	filterNames, err := decodeFilterNames(file.Filters)
	if err != nil {
		return inspectorSpec{}, fmt.Errorf("decode filters: %w", err)
	}
	prettyJSON := string(rawBytes)
	if prettyBytes, err := json.MarshalIndent(file, "", "  "); err == nil {
		prettyJSON = string(prettyBytes)
	}
	return inspectorSpec{
		FileName:    fileName,
		FilePath:    filePath,
		RawJSON:     prettyJSON,
		FuzzerName:  file.FuzzerName,
		NodesCount:  file.NodesCount,
		LogLevel:    file.LogLevel,
		Validator:   file.Validator,
		FilterNames: filterNames,
	}, nil
}

func decodeFilterFactories(rawFilters []interface{}) ([]NetworkFilterFactory, error) {
	filters := make([]NetworkFilterFactory, 0, len(rawFilters))
	for _, rawFilter := range rawFilters {
		filterConfig, err := json.Marshal(rawFilter)
		if err != nil {
			return nil, err
		}
		var filterFactory NetworkFilterFactory
		for _, regFactory := range registeredFilterFactories {
			filterFactory = regFactory.Unmarshal(filterConfig)
			if filterFactory != nil {
				break
			}
		}
		if filterFactory == nil {
			return nil, fmt.Errorf("no filter factory registered for %s", string(filterConfig))
		}
		filters = append(filters, filterFactory)
	}
	return filters, nil
}

func decodeFilterNames(rawFilters []interface{}) ([]string, error) {
	names := make([]string, 0, len(rawFilters))
	for _, rawFilter := range rawFilters {
		filterConfig, err := json.Marshal(rawFilter)
		if err != nil {
			return nil, err
		}
		var named struct {
			Name string
		}
		filters, err := decodeFilterFactories([]interface{}{rawFilter})
		if err != nil {
			return nil, err
		}
		if len(filters) == 0 {
			continue
		}
		if err := json.Unmarshal(filterConfig, &named); err == nil && named.Name != "" {
			names = append(names, named.Name)
			continue
		}
		names = append(names, simplifyTypeName(filters[0]))
	}
	return names, nil
}

func runInspectorSpec(spec inspectorSpec, updatePhase func(string)) (*inspectorReport, error) {
	var file FuzzerTestFile
	if err := json.Unmarshal([]byte(spec.RawJSON), &file); err != nil {
		return nil, err
	}
	if updatePhase == nil {
		updatePhase = func(string) {}
	}
	updatePhase("Decoding filters")
	filters, err := decodeFilterFactories(file.Filters)
	if err != nil {
		return nil, err
	}
	trafficFactory := MakeTrafficStatisticsFilterFactory(&TrafficStatisticsFilterConfig{})
	filters = append(filters, trafficFactory)

	netConfig := FuzzerConfig{
		FuzzerName:    fmt.Sprintf("%s-inspector-%d", file.FuzzerName, time.Now().UnixNano()),
		NodesCount:    file.NodesCount,
		Filters:       filters,
		LogLevel:      loggingLevel(file.LogLevel),
		DisableTraces: true,
	}

	updatePhase("Running benign baseline")
	runResult := benignBaselineRunResult(&netConfig, &file.Validator)
	updatePhase("Initializing attack network")
	network := MakeFuzzer(netConfig)
	if network == nil {
		return nil, errors.New("unable to initialize fuzzer")
	}

	report := &inspectorReport{
		GeneratedAt:    time.Now(),
		Spec:           spec,
		Initialization: snapshotInitialization(network),
	}

	updatePhase("Running attack")
	network.Start()
	_, attackRunResult := network.Run(file.Validator.NetworkRunTicks, file.Validator.NetworkRecoverTicks, agreementFuzzerInactivityTicks)
	updatePhase("Shutting down attack network")
	network.Shutdown()
	runResult.StartLowRound = attackRunResult.StartLowRound
	runResult.StartHighRound = attackRunResult.StartHighRound
	runResult.PreRecoveryLowRound = attackRunResult.PreRecoveryLowRound
	runResult.PreRecoveryHighRound = attackRunResult.PreRecoveryHighRound
	runResult.PostRecoveryLowRound = attackRunResult.PostRecoveryLowRound
	runResult.PostRecoveryHighRound = attackRunResult.PostRecoveryHighRound
	runResult.NetworkStalled = attackRunResult.NetworkStalled
	runResult.PreRecoveryRoundStats = attackRunResult.PreRecoveryRoundStats
	runResult.PostRecoveryRoundStats = attackRunResult.PostRecoveryRoundStats
	report.RunResult = snapshotRunResult(runResult)
	report.RunResult.Traffic = snapshotTraffic(trafficFactory)
	updatePhase("Evaluating results")
	report.Validation = evaluateValidation(file.Validator, report.RunResult)
	report.Passed = allChecksPassed(report.Validation.Checks)
	return report, nil
}

func runHighestPriorityInspectorSpec(spec inspectorSpec, updatePhase func(string)) (*highestPriorityInspectorReport, error) {
	var file FuzzerTestFile
	if err := json.Unmarshal([]byte(spec.RawJSON), &file); err != nil {
		return nil, err
	}
	if updatePhase == nil {
		updatePhase = func(string) {}
	}
	updatePhase("Decoding filters")
	filters, err := decodeFilterFactories(file.Filters)
	if err != nil {
		return nil, err
	}
	attackFactory := findPriorityAttackFilterFactory(filters)
	if attackFactory == nil {
		return nil, errors.New("priority inspector requires a priority proposer equivocation delay filter")
	}
	trafficFactory := MakeTrafficStatisticsFilterFactory(&TrafficStatisticsFilterConfig{})
	filters = append(filters, trafficFactory)

	netConfig := FuzzerConfig{
		FuzzerName:    fmt.Sprintf("%s-inspector-%d", file.FuzzerName, time.Now().UnixNano()),
		NodesCount:    file.NodesCount,
		Filters:       filters,
		LogLevel:      loggingLevel(file.LogLevel),
		DisableTraces: true,
	}

	updatePhase("Running benign baseline")
	runResult := benignBaselineRunResult(&netConfig, &file.Validator)
	updatePhase("Initializing attack network")
	network := MakeFuzzer(netConfig)
	if network == nil {
		return nil, errors.New("unable to initialize fuzzer")
	}

	report := &highestPriorityInspectorReport{
		GeneratedAt:    time.Now(),
		Spec:           spec,
		Initialization: snapshotInitialization(network),
	}

	updatePhase("Running attack")
	network.Start()
	_, attackRunResult := network.Run(file.Validator.NetworkRunTicks, file.Validator.NetworkRecoverTicks, agreementFuzzerInactivityTicks)
	updatePhase("Capturing attack telemetry")
	report.Attack = attackFactory.Snapshot()
	annotateHighestPriorityFinalization(&report.Attack, network, attackRunResult)
	report.Ledger = snapshotLedgerState(network, attackRunResult)
	updatePhase("Shutting down attack network")
	network.Shutdown()
	annotateHighestPriorityFrozenTargets(&report.Attack, netConfig.FuzzerName+".log")

	runResult.StartLowRound = attackRunResult.StartLowRound
	runResult.StartHighRound = attackRunResult.StartHighRound
	runResult.PreRecoveryLowRound = attackRunResult.PreRecoveryLowRound
	runResult.PreRecoveryHighRound = attackRunResult.PreRecoveryHighRound
	runResult.PostRecoveryLowRound = attackRunResult.PostRecoveryLowRound
	runResult.PostRecoveryHighRound = attackRunResult.PostRecoveryHighRound
	runResult.NetworkStalled = attackRunResult.NetworkStalled
	runResult.PreRecoveryRoundStats = attackRunResult.PreRecoveryRoundStats
	runResult.PostRecoveryRoundStats = attackRunResult.PostRecoveryRoundStats
	report.RunResult = snapshotRunResult(runResult)
	report.RunResult.Traffic = snapshotTraffic(trafficFactory)

	updatePhase("Evaluating results")
	report.Validation = evaluateValidation(file.Validator, report.RunResult)
	report.Passed = allChecksPassed(report.Validation.Checks)
	return report, nil
}

type priorityAttackSnapshotter interface {
	Snapshot() highestPriorityInspectorSnapshot
}

func findPriorityAttackFilterFactory(filters []NetworkFilterFactory) priorityAttackSnapshotter {
	for _, filter := range filters {
		if snapshotter, ok := filter.(priorityAttackSnapshotter); ok {
			return snapshotter
		}
	}
	return nil
}

func annotateHighestPriorityFinalization(snapshot *highestPriorityInspectorSnapshot, network *Fuzzer, attackRunResult *RunResult) {
	if snapshot == nil || network == nil || attackRunResult == nil {
		return
	}
	for i := range snapshot.Rounds {
		roundNum := basics.Round(snapshot.Rounds[i].Round)
		finalizedDigest, finalizedBlockHeaderProposer, finalized := finalizedRoundInfo(network, roundNum)
		if !finalized {
			snapshot.Rounds[i].Finalized = false
			snapshot.Rounds[i].FinalizedPhase = "Not finalized"
			continue
		}
		snapshot.Rounds[i].Finalized = true
		snapshot.Rounds[i].FinalizedDigest = finalizedDigest
		snapshot.Rounds[i].FinalizedBlockHeaderProposer = finalizedBlockHeaderProposer
		snapshot.Rounds[i].FinalizedProposer = ""
		snapshot.Rounds[i].FinalizedObserved = false
		snapshot.Rounds[i].FinalizedSource = -1
		for _, observed := range snapshot.Rounds[i].Proposers {
			if observed.BlockDigest == finalizedDigest {
				snapshot.Rounds[i].FinalizedObserved = true
				snapshot.Rounds[i].FinalizedProposer = observed.BlockHeaderProposer
				snapshot.Rounds[i].FinalizedSource = observed.SourceNode
				snapshot.Rounds[i].FinalizedRank = observed.PriorityRank
				break
			}
		}
		switch {
		case roundNum < attackRunResult.PreRecoveryHighRound:
			snapshot.Rounds[i].FinalizedPhase = "Pre-recovery"
		case roundNum < attackRunResult.PostRecoveryHighRound:
			snapshot.Rounds[i].FinalizedPhase = "Post-recovery"
		default:
			snapshot.Rounds[i].FinalizedPhase = "Finalized"
		}
	}
}

type priorityTraceEvent struct {
	Type         string `json:"Type"`
	Source       string `json:"Source"`
	Hash         string `json:"Hash"`
	ObjectRound  uint64 `json:"ObjectRound"`
	ObjectPeriod uint64 `json:"ObjectPeriod"`
}

func annotateHighestPriorityFrozenTargets(snapshot *highestPriorityInspectorSnapshot, logPath string) {
	if snapshot == nil || logPath == "" {
		return
	}
	file, err := os.Open(logPath)
	if err != nil {
		return
	}
	defer file.Close()

	type roundKey struct {
		round  uint64
		period uint64
	}
	frozenByRound := make(map[roundKey][]highestPriorityInspectorFrozenTarget)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event priorityTraceEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if event.Type != "ProposalFrozen" || event.Hash == "" {
			continue
		}
		node, ok := parseTraceServiceNode(event.Source)
		if !ok {
			continue
		}
		key := roundKey{round: event.ObjectRound, period: event.ObjectPeriod}
		frozenByRound[key] = append(frozenByRound[key], highestPriorityInspectorFrozenTarget{
			Node:           node,
			ProposalDigest: event.Hash,
			ProposalSource: -1,
		})
	}

	for i := range snapshot.Rounds {
		key := roundKey{round: snapshot.Rounds[i].Round, period: snapshot.Rounds[i].Period}
		targets := frozenByRound[key]
		if len(targets) == 0 {
			continue
		}
		sort.Slice(targets, func(i, j int) bool {
			return targets[i].Node < targets[j].Node
		})
		for j := range targets {
			source, branch, matched := attackRoundProposalSource(snapshot.Rounds[i], targets[j].ProposalDigest)
			targets[j].ProposalSource = source
			targets[j].ProposalBranch = branch
			targets[j].Matched = matched
		}
		snapshot.Rounds[i].FrozenTargets = targets
	}
}

func parseTraceServiceNode(source string) (int, bool) {
	rawNode, ok := strings.CutPrefix(source, "service-")
	if !ok {
		return 0, false
	}
	node, err := strconv.Atoi(rawNode)
	return node, err == nil
}

func attackRoundProposalSource(round highestPriorityInspectorRound, digest string) (int, string, bool) {
	for _, proposer := range round.Proposers {
		if proposer.BlockDigest == digest {
			return proposer.SourceNode, priorityBranchOriginal, true
		}
		if proposer.AlternateBlockDigest == digest {
			return proposer.SourceNode, priorityBranchAlternate, true
		}
	}
	return -1, "", false
}

func finalizedRoundInfo(network *Fuzzer, round basics.Round) (digest string, blockHeaderProposer string, finalized bool) {
	if network == nil {
		return "", "", false
	}
	for _, ledger := range network.ledgers {
		if ledger.NextRound() <= round {
			continue
		}
		ledger.mu.Lock()
		entry, ok := ledger.entries[round]
		ledger.mu.Unlock()
		if !ok {
			continue
		}
		return entry.Digest().String(), entry.BlockHeader.Proposer.String(), true
	}
	return "", "", false
}

func snapshotLedgerState(network *Fuzzer, attackRunResult *RunResult) inspectorLedgerState {
	state := inspectorLedgerState{
		NodeIDs: make([]int, 0),
		Rounds:  make([]inspectorLedgerRound, 0),
	}
	if network == nil || attackRunResult == nil {
		return state
	}

	nodeIDs := make([]int, 0, len(network.ledgers))
	for nodeID := range network.ledgers {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Ints(nodeIDs)
	state.NodeIDs = nodeIDs

	highRound := attackRunResult.PostRecoveryHighRound
	for round := basics.Round(1); round < highRound; round++ {
		row := inspectorLedgerRound{
			Round: uint64(round),
			Phase: ledgerRoundPhase(round, attackRunResult),
			Cells: make([]inspectorLedgerCell, 0, len(nodeIDs)),
		}

		digestSet := make(map[string]struct{})
		presentCount := 0
		for _, nodeID := range nodeIDs {
			cell := inspectorLedgerCell{NodeID: nodeID}
			ledger := network.ledgers[nodeID]
			ledger.mu.Lock()
			entry, ok := ledger.entries[round]
			ledger.mu.Unlock()
			if ok {
				cell.Present = true
				cell.Digest = entry.Digest().String()
				cell.Proposer = entry.BlockHeader.Proposer.String()
				presentCount++
				digestSet[cell.Digest] = struct{}{}
			}
			row.Cells = append(row.Cells, cell)
		}

		switch {
		case presentCount == 0:
			row.Status = "empty"
		case len(digestSet) > 1:
			row.Status = "conflicting"
		case presentCount < len(nodeIDs):
			row.Status = "partial"
		default:
			row.Status = "agreed"
		}

		state.Rounds = append(state.Rounds, row)
	}

	return state
}

func ledgerRoundPhase(round basics.Round, attackRunResult *RunResult) string {
	switch {
	case round < attackRunResult.PreRecoveryHighRound:
		return "Pre-recovery"
	case round < attackRunResult.PostRecoveryHighRound:
		return "Post-recovery"
	default:
		return "Finalized"
	}
}

func snapshotInitialization(network *Fuzzer) inspectorInitialization {
	result := inspectorInitialization{
		RuntimeFuzzerName:  network.networkName,
		TickGranularity:    network.tickGranularity.String(),
		AccelerateClock:    network.accelerateClock,
		DisableTraces:      network.disableTraces,
		BlockValidatorType: simplifyTypeName(network.blockValidator),
		Accounts:           make([]inspectorAccount, 0, len(network.accounts)),
		AgreementNodes:     make([]inspectorAgreementNode, 0, len(network.agreements)),
	}

	for i := range network.accounts {
		acct := network.accounts[i]
		balance := network.balances[acct.Parent]
		result.Accounts = append(result.Accounts, inspectorAccount{
			NodeID:      i,
			Address:     acct.Parent.String(),
			Status:      balance.Status.String(),
			Stake:       balance.MicroAlgos.Raw,
			FirstValid:  uint64(acct.FirstValid),
			LastValid:   uint64(acct.LastValid),
			VoteID:      fmt.Sprint(balance.VoteID),
			SelectionID: fmt.Sprint(balance.SelectionID),
		})

		tracerFilename := fmt.Sprintf("%s-%d", network.networkName, i)
		if network.disableTraces {
			tracerFilename = ""
		}
		result.AgreementNodes = append(result.AgreementNodes, inspectorAgreementNode{
			NodeID:             i,
			LedgerNextRound:    uint64(network.ledgers[i].NextRound()),
			LocalCadaverTarget: uint64(network.agreementParams[i].Local.CadaverSizeTarget),
			ClockType:          simplifyTypeName(network.clocks[i]),
			NetworkFacadeType:  simplifyTypeName(network.facades[i]),
			AccessorConfigured: network.crashAccessors[i].Handle != nil,
			TracerFilename:     tracerFilename,
		})
	}
	return result
}

func snapshotRunResult(runResult *RunResult) inspectorRunResult {
	if runResult == nil {
		return inspectorRunResult{}
	}
	return inspectorRunResult{
		StartLowRound:               uint64(runResult.StartLowRound),
		StartHighRound:              uint64(runResult.StartHighRound),
		PreRecoveryLowRound:         uint64(runResult.PreRecoveryLowRound),
		PreRecoveryHighRound:        uint64(runResult.PreRecoveryHighRound),
		PostRecoveryLowRound:        uint64(runResult.PostRecoveryLowRound),
		PostRecoveryHighRound:       uint64(runResult.PostRecoveryHighRound),
		NetworkStalled:              runResult.NetworkStalled,
		BenignPreRecoveryLowRound:   uint64(runResult.BenignPreRecoveryLowRound),
		BenignPreRecoveryHighRound:  uint64(runResult.BenignPreRecoveryHighRound),
		BenignPostRecoveryLowRound:  uint64(runResult.BenignPostRecoveryLowRound),
		BenignPostRecoveryHighRound: uint64(runResult.BenignPostRecoveryHighRound),
		BenignBaselineStalled:       runResult.BenignBaselineStalled,
		PreRecoveryRoundStats:       snapshotRoundStats(runResult.StartHighRound, runResult.PreRecoveryHighRound, runResult.PreRecoveryRoundStats),
		PostRecoveryRoundStats:      snapshotRoundStats(runResult.StartHighRound, runResult.PostRecoveryHighRound, runResult.PostRecoveryRoundStats),
	}
}

func snapshotTraffic(factory *TrafficStatisticsFilterFactory) inspectorTraffic {
	if factory == nil {
		return inspectorTraffic{}
	}
	factory.Gather()
	nodes := make([]inspectorTrafficNode, 0, len(factory.nodes))
	nodeIDs := make([]int, 0, len(factory.nodes))
	for nodeID := range factory.nodes {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Ints(nodeIDs)
	for _, nodeID := range nodeIDs {
		node := factory.nodes[nodeID]
		nodes = append(nodes, inspectorTrafficNode{
			NodeID:             nodeID,
			TotalSent:          snapshotTrafficMetric(node.totalSentMessage),
			TotalReceived:      snapshotTrafficMetric(node.totalReceivedMessage),
			IncomingDuplicates: snapshotTrafficMetric(node.incomingDuplicateMessage),
		})
	}
	return inspectorTraffic{
		TotalSent:          snapshotTrafficMetric(factory.totalSentMessage),
		TotalReceived:      snapshotTrafficMetric(factory.totalReceivedMessage),
		IncomingDuplicates: snapshotTrafficMetric(factory.incomingDuplicateMessage),
		Nodes:              nodes,
	}
}

func snapshotTrafficMetric(metric TrafficMetric) inspectorTrafficMetric {
	return inspectorTrafficMetric{
		Count: metric.Count,
		Bytes: metric.Bytes,
	}
}

func snapshotRoundStats(startHighRound, phaseHighRound basics.Round, stats RoundAgreementStats) inspectorRoundStats {
	return inspectorRoundStats{
		NoCommittedRounds:  phaseHighRound <= 1,
		NoProgress:         phaseHighRound == startHighRound,
		InspectedRounds:    roundsToUint64(stats.InspectedRounds),
		NoAgreementRounds:  roundsToUint64(stats.NoAgreementRounds),
		MissingRounds:      roundsToUint64(stats.MissingRounds),
		ConflictingRounds:  roundsToUint64(stats.ConflictingRounds),
		ConflictingDigests: roundDigestsToStrings(stats.ConflictingDigests),
	}
}

func roundsToUint64(rounds []basics.Round) []uint64 {
	out := make([]uint64, 0, len(rounds))
	for _, round := range rounds {
		out = append(out, uint64(round))
	}
	return out
}

func roundDigestsToStrings(roundDigests map[basics.Round][]string) map[string][]string {
	out := make(map[string][]string, len(roundDigests))
	for round, digests := range roundDigests {
		copied := append([]string(nil), digests...)
		out[fmt.Sprintf("%d", round)] = copied
	}
	return out
}

func evaluateValidation(cfg ValidatorConfig, result inspectorRunResult) inspectorValidation {
	checks := []inspectorCheck{
		{
			Name:        "CheckNetworkStalled",
			Description: "The run must not trip the network inactivity detector.",
			Applies:     true,
			Passed:      !result.NetworkStalled,
			Actual:      fmt.Sprintf("NetworkStalled=%t", result.NetworkStalled),
			Expected:    "NetworkStalled=false",
		},
		{
			Name:        "CheckNoSafetyViolation",
			Description: "No round may contain conflicting certified block digests before recovery.",
			Applies:     true,
			Passed:      len(result.PreRecoveryRoundStats.ConflictingRounds) == 0,
			Actual:      fmt.Sprintf("BenignPreRecoveryRounds=%d-%d, BenignPostRecoveryRounds=%d-%d, BenignBaselineStalled=%t; %s", result.BenignPreRecoveryLowRound, result.BenignPreRecoveryHighRound, result.BenignPostRecoveryLowRound, result.BenignPostRecoveryHighRound, result.BenignBaselineStalled, formatInspectorRoundStats(result.PreRecoveryRoundStats)),
			Expected:    "ConflictingRounds=[] with benign pre/post recovery ranges shown for comparison",
		},
	}

	if cfg.NetworkRecoverTicks > 0 {
		roundSpread := int64(result.PostRecoveryHighRound) - int64(result.PostRecoveryLowRound)
		checks = append(checks,
			inspectorCheck{
				Name:        "CheckNetworkRecovery/ConvergedRounds",
				Description: "After recovery, all nodes must end within one round of each other.",
				Applies:     true,
				Passed:      roundSpread <= 1,
				Actual:      fmt.Sprintf("PostRecoveryHighRound(%d)-PostRecoveryLowRound(%d)=%d; %s", result.PostRecoveryHighRound, result.PostRecoveryLowRound, roundSpread, formatInspectorRoundStats(result.PostRecoveryRoundStats)),
				Expected:    "<= 1",
			},
			inspectorCheck{
				Name:        "CheckNetworkRecovery/RecoveredToNewRound",
				Description: "After recovery, the highest round must differ from the pre-recovery high round.",
				Applies:     true,
				Passed:      result.PreRecoveryHighRound != result.PostRecoveryHighRound,
				Actual:      fmt.Sprintf("PreRecoveryHighRound=%d, PostRecoveryHighRound=%d", result.PreRecoveryHighRound, result.PostRecoveryHighRound),
				Expected:    "PreRecoveryHighRound != PostRecoveryHighRound",
			},
		)
	}

	return inspectorValidation{
		NetworkRunTicks:     cfg.NetworkRunTicks,
		NetworkRecoverTicks: cfg.NetworkRecoverTicks,
		InactivityTicks:     agreementFuzzerInactivityTicks,
		Checks:              checks,
	}
}

func allChecksPassed(checks []inspectorCheck) bool {
	for _, check := range checks {
		if check.Applies && !check.Passed {
			return false
		}
	}
	return true
}

func formatInspectorRoundStats(stats inspectorRoundStats) string {
	return fmt.Sprintf("NoCommittedRounds=%t, NoProgress=%t, ApplicableRounds=%v, NoAgreementRounds=%v, MissingRounds=%v, ConflictingRounds=%v, ConflictingDigests=%v",
		stats.NoCommittedRounds,
		stats.NoProgress,
		stats.InspectedRounds,
		stats.NoAgreementRounds,
		stats.MissingRounds,
		stats.ConflictingRounds,
		stats.ConflictingDigests,
	)
}

func buildAdvancedConfig(r *http.Request) (*generatedAdvancedFuzzerConfig, error) {
	query := r.URL.Query()
	target := query.Get("proposalTargetSelection")
	if target == "" {
		target = priorityModeHighest
	}

	attackMode := query.Get("attackMode")
	if attackMode == "" {
		attackMode = attackModeEquivocate
	}

	delivery := query.Get("deliveryTargetSelection")
	if delivery == "" {
		delivery = "50%"
	}

	deadlineAware := false
	if raw := query.Get("deadlineAware"); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid deadlineAware %q", raw)
		}
		deadlineAware = parsed
	}

	globalOverhead, err := intQuery(query.Get("globalCommOverheadTicks"), 1)
	if err != nil {
		return nil, fmt.Errorf("invalid globalCommOverheadTicks: %w", err)
	}
	decisionWindow, err := intQuery(query.Get("decisionWindowTicks"), 2)
	if err != nil {
		return nil, fmt.Errorf("invalid decisionWindowTicks: %w", err)
	}
	if target == proposalTargetSelectionAll && query.Get("decisionWindowTicks") == "" {
		decisionWindow = 0
	}
	nodesCount, err := intQuery(query.Get("nodesCount"), 10)
	if err != nil {
		return nil, fmt.Errorf("invalid nodesCount: %w", err)
	}
	runTicks, err := intQuery(query.Get("networkRunTicks"), 160)
	if err != nil {
		return nil, fmt.Errorf("invalid networkRunTicks: %w", err)
	}
	recoverTicks, err := intQuery(query.Get("networkRecoverTicks"), 160)
	if err != nil {
		return nil, fmt.Errorf("invalid networkRecoverTicks: %w", err)
	}
	if globalOverhead < 0 || decisionWindow < 0 || nodesCount <= 0 || runTicks < 0 || recoverTicks < 0 {
		return nil, errors.New("config values must be non-negative, and nodesCount must be positive")
	}

	return buildAdvancedConfigFromSpec(advancedConfigSpec{
		AttackMode:              attackMode,
		ProposalTargetSelection: target,
		DeadlineAware:           deadlineAware,
		GlobalCommOverheadTicks: globalOverhead,
		DeliveryTargetSelection: delivery,
		DecisionWindowTicks:     decisionWindow,
		NodesCount:              nodesCount,
		NetworkRunTicks:         runTicks,
		NetworkRecoverTicks:     recoverTicks,
		LogLevel:                4,
	})
}

func buildAdvancedConfigFromSpec(spec advancedConfigSpec) (*generatedAdvancedFuzzerConfig, error) {
	target := spec.ProposalTargetSelection
	if target == "" {
		target = priorityModeHighest
	}
	if target != priorityModeHighest && target != priorityModeLowest && target != proposalTargetSelectionAll {
		return nil, fmt.Errorf("invalid proposalTargetSelection %q", target)
	}

	attackMode := spec.AttackMode
	if attackMode == "" {
		attackMode = attackModeEquivocate
	}
	if attackMode != attackModeEquivocate && attackMode != attackModePartialDelivery {
		return nil, fmt.Errorf("invalid attackMode %q", attackMode)
	}

	delivery := spec.DeliveryTargetSelection
	if delivery == "" {
		delivery = "50%"
	}
	if delivery == highestPriorityTargetHalf {
		delivery = "50%"
	}
	if delivery == highestPriorityTargetQuorum {
		delivery = deliveryTargetSelectionThreshold
	}
	if delivery != "50%" && delivery != deliveryTargetSelectionThreshold {
		return nil, fmt.Errorf("invalid deliveryTargetSelection %q", delivery)
	}

	if spec.GlobalCommOverheadTicks < 0 ||
		spec.DecisionWindowTicks < 0 ||
		spec.NodesCount <= 0 ||
		spec.NetworkRunTicks < 0 ||
		spec.NetworkRecoverTicks < 0 {
		return nil, errors.New("config values must be non-negative, and nodesCount must be positive")
	}

	name := spec.FuzzerName
	if name == "" {
		name = generatedAdvancedConfigName(attackMode, target, delivery, spec.DeadlineAware, spec.GlobalCommOverheadTicks)
	}
	logLevel := spec.LogLevel
	if logLevel == 0 {
		logLevel = 4
	}
	quorumSize := derivedFilterQuorumSize(spec.NodesCount)

	return &generatedAdvancedFuzzerConfig{
		FuzzerName: name,
		NodesCount: spec.NodesCount,
		Filters: []generatedAdvancedFilterConfig{
			{
				Name:                    configurableProposerEquivocationFilterName,
				ProposalTargetSelection: target,
				AttackMode:              attackMode,
				DeadlineAware:           spec.DeadlineAware,
				GlobalCommOverheadTicks: spec.GlobalCommOverheadTicks,
				DeliveryTargetSelection: delivery,
				DecisionWindowTicks:     spec.DecisionWindowTicks,
				QuorumSize:              quorumSize,
			},
		},
		Validator: ValidatorConfig{
			NetworkRunTicks:     spec.NetworkRunTicks,
			NetworkRecoverTicks: spec.NetworkRecoverTicks,
		},
		LogLevel: logLevel,
	}, nil
}

func generatedAdvancedConfigName(attackMode, target, delivery string, deadlineAware bool, globalOverhead int) string {
	prefix := "configurableProposerAttack"
	switch attackMode {
	case attackModeEquivocate:
		prefix = "configurableProposerEquivocation"
	case attackModePartialDelivery:
		prefix = "configurableProposerPartialDelivery"
	case attackModeBenign:
		prefix = "configurableProposerBenign"
	}
	cleanNamePart := strings.NewReplacer("-", "_", "%", "pct", " ", "_").Replace
	nameParts := []string{prefix, cleanNamePart(target), cleanNamePart(delivery)}
	if deadlineAware {
		nameParts = append(nameParts, "deadline")
	} else {
		nameParts = append(nameParts, "immediate")
	}
	nameParts = append(nameParts, fmt.Sprintf("comm%d", globalOverhead))
	return strings.Join(nameParts, "_")
}

func derivedFilterQuorumSize(nodesCount int) int {
	return consensusThresholdSetSize(nodesCount)
}

func consensusThresholdSetSize(nodesCount int) int {
	if nodesCount <= 0 {
		return 0
	}
	return (4*nodesCount + 4) / 5
}

func intQuery(raw string, fallback int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	return strconv.Atoi(raw)
}

func simplifyTypeName(v interface{}) string {
	if v == nil {
		return ""
	}
	t := reflect.TypeOf(v)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	name := t.Name()
	if name != "" {
		return name
	}
	return strings.TrimLeft(reflect.TypeOf(v).String(), "*")
}

func hasFilterName(filters []string, name string) bool {
	for _, filter := range filters {
		if filter == name {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func loggingLevel(level int) logging.Level {
	return logging.Level(level)
}

var inspectorPage = template.Must(template.New("agreement-fuzzer-inspector").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Agreement Fuzzer Inspector</title>
  <style>
    :root {
      --bg: #f3efe4;
      --card: #fffaf2;
      --ink: #1e2a2f;
      --muted: #6a7377;
      --accent: #1d6b5c;
      --accent-2: #d77c31;
      --border: #d8cbb6;
      --good: #1d6b5c;
      --bad: #ab3d2f;
    }
    body {
      margin: 0;
      font-family: Georgia, "Times New Roman", serif;
      color: var(--ink);
      background:
        radial-gradient(circle at top left, rgba(215,124,49,0.14), transparent 30%),
        linear-gradient(180deg, #f7f2e8, var(--bg));
    }
    main {
      max-width: 1100px;
      margin: 0 auto;
      padding: 24px;
    }
    .hero, .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 18px;
      box-shadow: 0 12px 40px rgba(43, 44, 29, 0.08);
      padding: 20px;
      margin-bottom: 18px;
    }
    h1, h2 {
      margin: 0 0 12px;
      font-weight: 600;
    }
    p {
      margin: 8px 0;
      color: var(--muted);
    }
    .controls {
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      align-items: center;
    }
    select, input, button {
      font: inherit;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: white;
    }
    button {
      background: var(--accent);
      color: white;
      border: none;
      cursor: pointer;
    }
    button:disabled {
      opacity: 0.6;
      cursor: progress;
    }
    .status {
      font-weight: 600;
      color: var(--accent);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    .metric {
      background: white;
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px;
    }
    .metric strong {
      display: block;
      font-size: 1.2rem;
      margin-top: 4px;
      color: var(--ink);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.95rem;
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    .pass {
      color: var(--good);
      font-weight: 700;
    }
    .fail {
      color: var(--bad);
      font-weight: 700;
    }
    pre {
      background: #f5efe3;
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }
  </style>
</head>
<body>
  <main>
    <section class="hero">
      <h1>Agreement Fuzzer Inspector</h1>
      <p>Run one agreement fuzzer from <code>agreement/fuzzer/testdata</code> and inspect both the initialization snapshot and the exact validator comparisons used to decide pass or fail.</p>
      <div class="controls">
        <label for="fuzzer-select">Fuzzer JSON</label>
        <select id="fuzzer-select"></select>
        <button id="run-btn">Run inspection</button>
        <span id="status" class="status">Loading available fuzzers...</span>
      </div>
    </section>

    <section id="summary" class="panel" hidden></section>
    <section id="init" class="panel" hidden></section>
    <section id="checks" class="panel" hidden></section>
    <section id="traffic" class="panel" hidden></section>
    <section id="raw" class="panel" hidden></section>
  </main>

  <script>
    const select = document.getElementById("fuzzer-select");
    const runBtn = document.getElementById("run-btn");
    const status = document.getElementById("status");
    const summary = document.getElementById("summary");
    const init = document.getElementById("init");
    const checks = document.getElementById("checks");
    const traffic = document.getElementById("traffic");
    const raw = document.getElementById("raw");
    let statusPoll = null;

    async function loadFuzzers() {
      const response = await fetch("/api/fuzzers");
      const specs = await response.json();
      select.innerHTML = "";
      for (const spec of specs) {
        const option = document.createElement("option");
        option.value = spec.fileName;
        option.textContent = spec.fileName + " (" + spec.fuzzerName + ")";
        select.appendChild(option);
      }
      status.textContent = specs.length ? "Ready to inspect." : "No fuzzer JSON files found.";
      if (specs.length) {
        const params = new URLSearchParams(window.location.search);
        if (params.get("fuzzer")) {
          select.value = params.get("fuzzer");
        }
      }
    }

    function renderSummary(report) {
      summary.hidden = false;
      const outcomeClass = report.passed ? "pass" : "fail";
      const outcomeText = report.passed ? "PASS" : "FAIL";
      const filtersText = report.spec.filterNames.join(", ") || "none";
      summary.innerHTML =
        "<h2>Run Summary</h2>" +
        "<div class=\"grid\">" +
          "<div class=\"metric\">Outcome<strong class=\"" + outcomeClass + "\">" + outcomeText + "</strong></div>" +
          "<div class=\"metric\">Fuzzer<strong>" + report.spec.fuzzerName + "</strong></div>" +
          "<div class=\"metric\">Runtime Name<strong>" + report.initialization.runtimeFuzzerName + "</strong></div>" +
          "<div class=\"metric\">Nodes<strong>" + report.spec.nodesCount + "</strong></div>" +
          "<div class=\"metric\">Run Ticks<strong>" + report.validation.networkRunTicks + "</strong></div>" +
          "<div class=\"metric\">Recover Ticks<strong>" + report.validation.networkRecoverTicks + "</strong></div>" +
          "<div class=\"metric\">Inactivity Threshold<strong>" + report.validation.inactivityTicks + "</strong></div>" +
          "<div class=\"metric\">Benign Pre-Recovery Rounds<strong>" + report.runResult.benignPreRecoveryLowRound + " - " + report.runResult.benignPreRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Benign Post-Recovery Rounds<strong>" + report.runResult.benignPostRecoveryLowRound + " - " + report.runResult.benignPostRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Benign Baseline Stalled<strong>" + report.runResult.benignBaselineStalled + "</strong></div>" +
        "</div>" +
        "<p>Filters: " + filtersText + "</p>";
    }

    function renderInit(report) {
      init.hidden = false;
      const accountsRows = report.initialization.accounts.map((account) =>
        "<tr>" +
          "<td>" + account.nodeID + "</td>" +
          "<td><code>" + escapeHtml(account.address) + "</code></td>" +
          "<td>" + account.status + "</td>" +
          "<td>" + account.stake + "</td>" +
          "<td>" + account.firstValid + "</td>" +
          "<td>" + account.lastValid + "</td>" +
        "</tr>"
      ).join("");
      const agreementRows = report.initialization.agreementNodes.map((node) =>
        "<tr>" +
          "<td>" + node.nodeID + "</td>" +
          "<td>" + node.ledgerNextRound + "</td>" +
          "<td>" + node.localCadaverTarget + "</td>" +
          "<td>" + node.clockType + "</td>" +
          "<td>" + node.networkFacadeType + "</td>" +
          "<td>" + node.accessorConfigured + "</td>" +
          "<td><code>" + escapeHtml(node.tracerFilename || "(disabled)") + "</code></td>" +
        "</tr>"
      ).join("");
      init.innerHTML =
        "<h2>Initialization Snapshot</h2>" +
        "<div class=\"grid\">" +
          "<div class=\"metric\">Tick Granularity<strong>" + report.initialization.tickGranularity + "</strong></div>" +
          "<div class=\"metric\">Accelerate Clock<strong>" + report.initialization.accelerateClock + "</strong></div>" +
          "<div class=\"metric\">Disable Traces<strong>" + report.initialization.disableTraces + "</strong></div>" +
          "<div class=\"metric\">Block Validator Type<strong>" + report.initialization.blockValidatorType + "</strong></div>" +
          "<div class=\"metric\">Log Level<strong>" + report.spec.logLevel + "</strong></div>" +
        "</div>" +
        "<h2 style=\"margin-top:18px;\">Accounts</h2>" +
        "<table><thead><tr><th>Node</th><th>Address</th><th>Status</th><th>Stake</th><th>FirstValid</th><th>LastValid</th></tr></thead><tbody>" +
        accountsRows +
        "</tbody></table>" +
        "<h2 style=\"margin-top:18px;\">Agreement Nodes</h2>" +
        "<table><thead><tr><th>Node</th><th>Ledger Next Round</th><th>Cadaver Target</th><th>Clock Type</th><th>Facade Type</th><th>Accessor</th><th>Tracer</th></tr></thead><tbody>" +
        agreementRows +
        "</tbody></table>";
    }

    function renderChecks(report) {
      checks.hidden = false;
      const checkRows = report.validation.checks.map((check) => {
        const className = check.passed ? "pass" : "fail";
        const outcome = check.passed ? "PASS" : "FAIL";
        return "<tr>" +
          "<td><code>" + escapeHtml(check.name) + "</code></td>" +
          "<td>" + check.description + "</td>" +
          "<td><code>" + escapeHtml(check.actual) + "</code></td>" +
          "<td><code>" + escapeHtml(check.expected) + "</code></td>" +
          "<td class=\"" + className + "\">" + outcome + "</td>" +
        "</tr>";
      }).join("");
      checks.innerHTML =
        "<h2>Pass/Fail Checks</h2>" +
        "<table><thead><tr><th>Check</th><th>Description</th><th>Actual</th><th>Expected</th><th>Passed</th></tr></thead><tbody>" +
        checkRows +
        "</tbody></table>" +
        "<h2 style=\"margin-top:18px;\">Run Result</h2>" +
        "<div class=\"grid\">" +
          "<div class=\"metric\">Experiment Set<strong>" + report.spec.fileName + "</strong></div>" +
          "<div class=\"metric\">Experiment Name<strong>" + report.spec.fuzzerName + "</strong></div>" +
          "<div class=\"metric\">Start Rounds<strong>" + report.runResult.startLowRound + " - " + report.runResult.startHighRound + "</strong></div>" +
          "<div class=\"metric\">Pre-Recovery Rounds<strong>" + report.runResult.preRecoveryLowRound + " - " + report.runResult.preRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Post-Recovery Rounds<strong>" + report.runResult.postRecoveryLowRound + " - " + report.runResult.postRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Benign Pre-Recovery Rounds<strong>" + report.runResult.benignPreRecoveryLowRound + " - " + report.runResult.benignPreRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Benign Post-Recovery Rounds<strong>" + report.runResult.benignPostRecoveryLowRound + " - " + report.runResult.benignPostRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Network Stalled<strong>" + report.runResult.networkStalled + "</strong></div>" +
          "<div class=\"metric\">Benign Baseline Stalled<strong>" + report.runResult.benignBaselineStalled + "</strong></div>" +
        "</div>";
    }

    function renderTraffic(report) {
      traffic.hidden = false;
      const nodeRows = report.runResult.traffic.nodes.map((node) =>
        "<tr>" +
          "<td>" + node.nodeID + "</td>" +
          "<td>" + node.totalSent.count + "</td>" +
          "<td>" + node.totalSent.bytes + "</td>" +
          "<td>" + node.totalReceived.count + "</td>" +
          "<td>" + node.totalReceived.bytes + "</td>" +
          "<td>" + node.incomingDuplicates.count + "</td>" +
          "<td>" + node.incomingDuplicates.bytes + "</td>" +
        "</tr>"
      ).join("");
      traffic.innerHTML =
        "<h2>Traffic</h2>" +
        "<div class=\"grid\">" +
          "<div class=\"metric\">Total Sent Messages<strong>" + report.runResult.traffic.totalSent.count + "</strong></div>" +
          "<div class=\"metric\">Total Sent Bytes<strong>" + report.runResult.traffic.totalSent.bytes + "</strong></div>" +
          "<div class=\"metric\">Total Received Messages<strong>" + report.runResult.traffic.totalReceived.count + "</strong></div>" +
          "<div class=\"metric\">Total Received Bytes<strong>" + report.runResult.traffic.totalReceived.bytes + "</strong></div>" +
          "<div class=\"metric\">Duplicate Receives<strong>" + report.runResult.traffic.incomingDuplicates.count + "</strong></div>" +
          "<div class=\"metric\">Duplicate Receive Bytes<strong>" + report.runResult.traffic.incomingDuplicates.bytes + "</strong></div>" +
        "</div>" +
        "<h2 style=\"margin-top:18px;\">Per Node</h2>" +
        "<table><thead><tr><th>Node</th><th>Sent Count</th><th>Sent Bytes</th><th>Received Count</th><th>Received Bytes</th><th>Duplicate Count</th><th>Duplicate Bytes</th></tr></thead><tbody>" +
        nodeRows +
        "</tbody></table>";
    }

    function renderRaw(report) {
      raw.hidden = false;
      raw.innerHTML =
        "<h2>Raw JSON Config</h2>" +
        "<pre>" + escapeHtml(report.spec.rawJSON) + "</pre>";
    }

    function escapeHtml(input) {
      return input
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;");
    }

    function formatElapsed(startedAt) {
      if (!startedAt) {
        return "";
      }
      const started = new Date(startedAt);
      if (Number.isNaN(started.getTime())) {
        return "";
      }
      const elapsedSeconds = Math.max(0, Math.floor((Date.now() - started.getTime()) / 1000));
      return " (" + elapsedSeconds + "s)";
    }

    async function refreshRunStatus() {
      const response = await fetch("/api/status");
      if (!response.ok) {
        throw new Error(await response.text());
      }
      const runStatus = await response.json();
      if (!runStatus.running) {
        if (statusPoll) {
          clearInterval(statusPoll);
          statusPoll = null;
        }
        return;
      }
      status.textContent = "Running " + runStatus.name + ": " + runStatus.phase + formatElapsed(runStatus.startedAt);
    }

    function startStatusPolling() {
      if (statusPoll) {
        clearInterval(statusPoll);
      }
      statusPoll = setInterval(() => {
        refreshRunStatus().catch(() => {});
      }, 1000);
    }

    async function runInspection() {
      const name = select.value;
      if (!name) {
        return;
      }
      runBtn.disabled = true;
      status.textContent = "Starting " + name + "...";
      startStatusPolling();
      try {
        const response = await fetch("/api/run?name=" + encodeURIComponent(name), { method: "POST" });
        if (!response.ok) {
          const message = await response.text();
          status.textContent = message;
          return;
        }
        const report = await response.json();
        renderSummary(report);
        renderInit(report);
        renderChecks(report);
        renderTraffic(report);
        renderRaw(report);
        const url = new URL(window.location.href);
        url.searchParams.set("fuzzer", name);
        window.history.replaceState({}, "", url);
        status.textContent = "Completed " + name + " with " + (report.passed ? "PASS" : "FAIL") + ".";
      } catch (err) {
        status.textContent = err && err.message ? err.message : "Run failed.";
      } finally {
        if (statusPoll) {
          clearInterval(statusPoll);
          statusPoll = null;
        }
        runBtn.disabled = false;
      }
    }

    runBtn.addEventListener("click", runInspection);
    loadFuzzers().catch((err) => {
      status.textContent = err.message;
    });
  </script>
</body>
</html>`))

var highestPriorityInspectorPage = template.Must(template.New("highest-priority-inspector").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Configurable Proposer Attack Inspector</title>
  <style>
    :root {
      --bg: #f0eadf;
      --card: #fffaf1;
      --card-strong: #24312f;
      --ink: #17211f;
      --muted: #68736f;
      --accent: #bd6b35;
      --accent-2: #176b61;
      --accent-3: #d6a557;
      --border: #ddccb8;
      --good: #176b61;
      --bad: #ad4034;
      --shadow: 0 18px 50px rgba(36, 49, 47, 0.12);
    }
    body {
      margin: 0;
      font-family: "Iowan Old Style", "Palatino Linotype", Georgia, serif;
      color: var(--ink);
      background:
        radial-gradient(circle at 12% 0%, rgba(214,165,87,0.28), transparent 28%),
        radial-gradient(circle at 85% 8%, rgba(23,107,97,0.16), transparent 30%),
        linear-gradient(135deg, #fcf7ed 0%, var(--bg) 52%, #e8dfd1 100%);
    }
    main {
      max-width: 1440px;
      margin: 0 auto;
      padding: 24px;
    }
    .hero, .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 24px;
      box-shadow: var(--shadow);
      padding: 22px;
      margin-bottom: 18px;
      overflow: hidden;
    }
    .hero {
      position: relative;
      background:
        linear-gradient(135deg, rgba(255,250,241,0.96), rgba(248,238,222,0.9)),
        repeating-linear-gradient(45deg, rgba(189,107,53,0.08) 0 1px, transparent 1px 18px);
    }
    .hero::before {
      content: "";
      position: absolute;
      inset: auto -80px -120px auto;
      width: 260px;
      height: 260px;
      border-radius: 50%;
      background: rgba(23,107,97,0.12);
      pointer-events: none;
    }
    h1, h2 {
      margin: 0 0 12px;
      font-weight: 600;
    }
    h1 {
      max-width: 820px;
      font-size: clamp(2rem, 5vw, 4.6rem);
      line-height: 0.95;
      letter-spacing: -0.045em;
    }
    p {
      margin: 8px 0;
      color: var(--muted);
    }
    .eyebrow {
      display: inline-flex;
      gap: 8px;
      align-items: center;
      margin-bottom: 12px;
      color: var(--accent-2);
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
    }
    .hero-grid {
      position: relative;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(360px, 0.72fr);
      gap: 18px;
      align-items: stretch;
    }
    .hero-copy {
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      min-height: 360px;
    }
    .configurator {
      display: grid;
      gap: 14px;
    }
    .control-card {
      background: rgba(255,255,255,0.68);
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 16px;
      backdrop-filter: blur(8px);
    }
    .control-card h2 {
      font-size: 1.05rem;
      margin-bottom: 8px;
    }
    .controls {
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      align-items: center;
    }
    .control-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }
    .field {
      display: grid;
      gap: 6px;
    }
    label {
      color: var(--muted);
      font-size: 0.83rem;
      font-weight: 700;
      letter-spacing: 0.02em;
    }
    .field-note {
      color: var(--muted);
      font-size: 0.82rem;
      line-height: 1.35;
    }
    select, input, button {
      font: inherit;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: white;
      min-width: 0;
    }
    button {
      background: var(--accent);
      color: white;
      border: none;
      cursor: pointer;
      box-shadow: 0 8px 20px rgba(189,107,53,0.22);
    }
    .button-secondary {
      background: var(--card-strong);
      box-shadow: 0 8px 20px rgba(36,49,47,0.22);
    }
    button:disabled {
      opacity: 0.6;
      cursor: progress;
    }
    .status {
      font-weight: 600;
      color: var(--accent);
    }
    .status-bar {
      display: inline-flex;
      align-items: center;
      min-height: 40px;
      padding: 8px 12px;
      border-radius: 14px;
      background: rgba(255,255,255,0.62);
      border: 1px solid var(--border);
    }
    .filter-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 12px;
    }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border-radius: 999px;
      padding: 7px 10px;
      background: #fff6e8;
      border: 1px solid var(--border);
      color: var(--ink);
      max-width: 100%;
      overflow-wrap: anywhere;
    }
    .pill strong {
      color: var(--accent-2);
    }
    .section-kicker {
      color: var(--accent);
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      margin-bottom: 8px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    .metric {
      background: white;
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px;
    }
    .metric strong {
      display: block;
      font-size: 1.15rem;
      margin-top: 4px;
      overflow-wrap: anywhere;
    }
    .table-wrap {
      width: 100%;
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: 14px;
      background: white;
    }
    .table-wrap table {
      margin: 0;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.95rem;
      table-layout: auto;
    }
    .ledger-table {
      min-width: 960px;
    }
    .attack-table {
      min-width: 1560px;
    }
    .checks-table {
      min-width: 760px;
    }
    .config-table {
      min-width: 760px;
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      overflow-wrap: anywhere;
    }
    th {
      position: sticky;
      top: 0;
      z-index: 1;
      background: #fff7ed;
      white-space: nowrap;
      font-size: 0.82rem;
      letter-spacing: 0.01em;
    }
    tbody tr:nth-child(even) {
      background: rgba(245, 239, 227, 0.38);
    }
    .chip {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 12px;
      font-size: 0.85rem;
      border: 1px solid var(--border);
      margin-right: 6px;
      margin-bottom: 6px;
      background: white;
      max-width: 100%;
      overflow-wrap: anywhere;
      line-height: 1.35;
    }
    .chip.attacked {
      background: #f0e2cf;
      border-color: #c9874f;
      box-shadow: inset 0 0 0 1px rgba(139, 76, 31, 0.08);
    }
    .chip.finalized {
      background: #e5f3ed;
      border-color: #2d8a71;
      box-shadow: inset 0 0 0 1px rgba(29, 107, 92, 0.08);
    }
    .winner-label {
      color: var(--accent);
      font-weight: 700;
    }
    .finalized-label {
      color: var(--accent-2);
      font-weight: 700;
    }
    .address-cell code {
      display: inline-block;
      max-width: 18ch;
    }
    .soft-targets {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      min-width: 250px;
    }
    .soft-target {
      background: #f8f1e8;
      border-color: #d4bfa9;
    }
    .soft-target.unmatched {
      background: #f7e8e4;
      border-color: #cf8a7e;
    }
    .muted {
      color: var(--muted);
    }
    .pass { color: var(--good); font-weight: 700; }
    .fail { color: var(--bad); font-weight: 700; }
    code {
      white-space: normal;
      overflow-wrap: anywhere;
    }
    pre {
      background: #f5efe3;
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }
    @media (max-width: 900px) {
      main {
        padding: 14px;
      }
      .hero-grid {
        grid-template-columns: 1fr;
      }
      .hero-copy {
        min-height: auto;
      }
      .control-grid {
        grid-template-columns: 1fr;
      }
    }
  </style>
</head>
<body>
  <main>
    <section class="hero">
      <div class="hero-grid">
        <div class="hero-copy">
          <div>
            <div class="eyebrow">Agreement fuzzer / configurable adversary</div>
            <h1>Configurable Proposer Attack Inspector</h1>
            <p>Run and compare experiments backed by <code>ConfigurableProposerEquivocationFilter</code>. The page now mirrors the filter knobs directly: who is targeted, whether payloads are equivocated or partially delivered, how timing is scheduled, and which validator sets receive the proposal.</p>
          </div>
          <div class="control-card">
            <h2>Checked-in experiment</h2>
            <div class="field">
              <label for="fuzzer-select">Generated JSON fixture</label>
              <select id="fuzzer-select"></select>
            </div>
            <div id="selected-config" class="filter-pills"></div>
            <div class="controls" style="margin-top:12px;">
              <button id="run-btn">Run inspection</button>
              <span id="status" class="status status-bar">Loading advanced experiments...</span>
            </div>
          </div>
        </div>
        <div class="configurator">
          <div class="control-card">
            <h2>Generate custom config</h2>
            <p>Build an in-browser JSON config from the same server-side configurator used to regenerate the checked-in fixtures.</p>
            <div class="control-grid">
              <div class="field">
                <label for="attack-mode-select">Attack mode</label>
                <select id="attack-mode-select">
                  <option value="equivocate">Equivocate</option>
                  <option value="partial-delivery">Partial delivery</option>
                </select>
              </div>
              <div class="field">
                <label for="proposal-target-select">Proposal target selection</label>
                <select id="proposal-target-select">
                  <option value="highest">Highest priority proposer</option>
                  <option value="lowest">Lowest priority proposer</option>
                  <option value="all">All proposers</option>
                </select>
              </div>
              <div class="field">
                <label for="deadline-aware-select">Deadline aware scheduling</label>
                <select id="deadline-aware-select">
                  <option value="true">True</option>
                  <option value="false">False</option>
                </select>
              </div>
              <div class="field">
                <label for="delivery-target-select">Delivery target selection</label>
                <select id="delivery-target-select">
                  <option value="50%">50% split</option>
                  <option value="threshold">Threshold sets</option>
                </select>
              </div>
              <div class="field">
                <label for="global-overhead-input">Global comm overhead ticks</label>
                <input id="global-overhead-input" type="number" min="0" value="1" />
              </div>
              <div class="field">
                <label for="decision-window-input">Decision window ticks</label>
                <input id="decision-window-input" type="number" min="0" value="2" />
              </div>
              <div class="field">
                <label>Derived threshold-set size</label>
                <span id="consensus-threshold-note" class="field-note">80% threshold hold: 8 of 10 nodes.</span>
              </div>
              <div class="field">
                <label for="nodes-count-input">Nodes count</label>
                <input id="nodes-count-input" type="number" min="1" value="10" />
              </div>
              <div class="field">
                <label for="run-ticks-input">Network run ticks</label>
                <input id="run-ticks-input" type="number" min="0" value="160" />
              </div>
              <div class="field">
                <label for="recover-ticks-input">Network recover ticks</label>
                <input id="recover-ticks-input" type="number" min="0" value="160" />
              </div>
            </div>
            <div class="controls" style="margin-top:12px;">
              <button id="generate-config-btn" class="button-secondary" type="button">Generate config</button>
              <button id="run-generated-config-btn" type="button" disabled>Run generated config</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section id="summary" class="panel" hidden></section>
    <section id="config-panel" class="panel" hidden></section>
    <section id="attack-rounds" class="panel" hidden></section>
    <section id="checks" class="panel" hidden></section>
    <section id="raw" class="panel" hidden></section>
    <section id="ledger" class="panel" hidden></section>
  </main>

  <script>
    const select = document.getElementById("fuzzer-select");
    const runBtn = document.getElementById("run-btn");
    const status = document.getElementById("status");
    const summary = document.getElementById("summary");
    const configPanel = document.getElementById("config-panel");
    const ledger = document.getElementById("ledger");
    const attackRounds = document.getElementById("attack-rounds");
    const checks = document.getElementById("checks");
    const raw = document.getElementById("raw");
    const selectedConfig = document.getElementById("selected-config");
    const generateConfigBtn = document.getElementById("generate-config-btn");
    const runGeneratedConfigBtn = document.getElementById("run-generated-config-btn");
    const attackModeSelect = document.getElementById("attack-mode-select");
    const proposalTargetSelect = document.getElementById("proposal-target-select");
    const deadlineAwareSelect = document.getElementById("deadline-aware-select");
    const globalOverheadInput = document.getElementById("global-overhead-input");
    const deliveryTargetSelect = document.getElementById("delivery-target-select");
    const decisionWindowInput = document.getElementById("decision-window-input");
    const consensusThresholdNote = document.getElementById("consensus-threshold-note");
    const nodesCountInput = document.getElementById("nodes-count-input");
    const runTicksInput = document.getElementById("run-ticks-input");
    const recoverTicksInput = document.getElementById("recover-ticks-input");
    let statusPoll = null;
    let specsByName = {};
    let generatedConfig = null;

    async function loadFuzzers() {
      const response = await fetch("/api/advanced-fuzzers");
      const specs = await response.json();
      select.innerHTML = "";
      specsByName = {};
      for (const spec of specs) {
        specsByName[spec.fileName] = spec;
        const option = document.createElement("option");
        option.value = spec.fileName;
        option.textContent = spec.fileName + " (" + spec.fuzzerName + ")";
        select.appendChild(option);
      }
      status.textContent = specs.length ? "Ready to inspect priority proposer rounds." : "No priority proposer experiments found.";
      if (specs.length) {
        const params = new URLSearchParams(window.location.search);
        if (params.get("fuzzer")) {
          select.value = params.get("fuzzer");
        }
      }
      syncControlsFromSelectedFixture();
    }

    function parseRawConfig(rawJSON) {
      try {
        return JSON.parse(rawJSON || "{}");
      } catch (err) {
        return {};
      }
    }

    function firstFilter(config) {
      const filters = Array.isArray(config.Filters) ? config.Filters : [];
      return filters.length ? filters[0] : {};
    }

    function deliveryLabel(delivery) {
      if (delivery === "half") return "50%";
      if (delivery === "quorum") return "threshold";
      return delivery || "50%";
    }

    function consensusThreshold(nodesCount) {
      const nodes = Number(nodesCount) || 0;
      if (nodes <= 0) return 0;
      return Math.ceil(0.8 * nodes);
    }

    function consensusThresholdDisplay(nodesCount) {
      const nodes = Number(nodesCount) || 0;
      if (nodes <= 0) return "unknown";
      return consensusThreshold(nodes) + " of " + nodes + " nodes";
    }

    function filterQuorumDisplay(delivery, quorumSize, nodesCount) {
      const normalized = deliveryLabel(delivery);
      const derived = Number(quorumSize) || consensusThreshold(nodesCount);
      if (normalized !== "threshold") {
        return derived + " recorded; not used by 50% delivery";
      }
      return derived + " recipients per branch";
    }

    function filterSummaryPills(config) {
      const filter = firstFilter(config);
      const delivery = deliveryLabel(filter.DeliveryTargetSelection);
      return [
        ["filter", filter.Name || "unknown"],
        ["attack", filter.AttackMode || "equivocate"],
        ["proposal target", filter.ProposalTargetSelection || "highest"],
        ["deadline aware", String(!!filter.DeadlineAware)],
        ["comm overhead", String(filter.GlobalCommOverheadTicks || 0) + " ticks"],
        ["delivery", delivery],
        ["decision window", String(filter.DecisionWindowTicks || 0) + " ticks"],
        ["80% threshold hold", consensusThresholdDisplay(config.NodesCount)],
        ["filter threshold target", filterQuorumDisplay(delivery, filter.QuorumSize, config.NodesCount)],
        ["nodes", String(config.NodesCount || 0)],
        ["run", String((config.Validator && config.Validator.NetworkRunTicks) || 0) + " ticks"]
      ].map((pair) =>
        "<span class=\"pill\"><strong>" + escapeHtml(pair[0]) + "</strong> " + escapeHtml(pair[1]) + "</span>"
      ).join("");
    }

    function updateQuorumControlState() {
      const thresholdDelivery = deliveryTargetSelect.value === "threshold";
      const thresholdText = consensusThresholdDisplay(nodesCountInput.value);
      consensusThresholdNote.textContent = thresholdDelivery
        ? "Derived from the 80% threshold hold: " + thresholdText + " per branch."
        : "Raw QuorumSize records the 80% threshold hold: " + thresholdText + ". 50% delivery ignores it for recipient selection.";
    }

    function syncControlsFromSelectedFixture() {
      const spec = specsByName[select.value];
      if (!spec) {
        selectedConfig.innerHTML = "";
        return;
      }
      const config = parseRawConfig(spec.rawJSON);
      const filter = firstFilter(config);
      attackModeSelect.value = filter.AttackMode || "equivocate";
      proposalTargetSelect.value = filter.ProposalTargetSelection || "highest";
      deadlineAwareSelect.value = String(!!filter.DeadlineAware);
      globalOverheadInput.value = filter.GlobalCommOverheadTicks || 0;
      deliveryTargetSelect.value = deliveryLabel(filter.DeliveryTargetSelection);
      decisionWindowInput.value = filter.DecisionWindowTicks || 0;
      nodesCountInput.value = config.NodesCount || 10;
      runTicksInput.value = config.Validator ? config.Validator.NetworkRunTicks : 160;
      recoverTicksInput.value = config.Validator ? config.Validator.NetworkRecoverTicks : 160;
      updateQuorumControlState();
      selectedConfig.innerHTML = filterSummaryPills(config);
    }

    function escapeHtml(input) {
      return String(input)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;");
    }

    function formatElapsed(startedAt) {
      if (!startedAt) return "";
      const started = new Date(startedAt);
      if (Number.isNaN(started.getTime())) return "";
      const elapsedSeconds = Math.max(0, Math.floor((Date.now() - started.getTime()) / 1000));
      return " (" + elapsedSeconds + "s)";
    }

    async function refreshRunStatus() {
      const response = await fetch("/api/status");
      if (!response.ok) throw new Error(await response.text());
      const runStatus = await response.json();
      if (!runStatus.running) {
        if (statusPoll) {
          clearInterval(statusPoll);
          statusPoll = null;
        }
        return;
      }
      status.textContent = "Running " + runStatus.name + ": " + runStatus.phase + formatElapsed(runStatus.startedAt);
    }

    function startStatusPolling() {
      if (statusPoll) clearInterval(statusPoll);
      statusPoll = setInterval(() => {
        refreshRunStatus().catch(() => {});
      }, 1000);
    }

    function renderSummary(report) {
      summary.hidden = false;
      const outcomeClass = report.passed ? "pass" : "fail";
      const outcomeText = report.passed ? "PASS" : "FAIL";
      const attack = report.attack || {};
      summary.innerHTML =
        "<div class=\"section-kicker\">Run result</div>" +
        "<h2>Experiment Summary</h2>" +
        "<div class=\"grid\">" +
          "<div class=\"metric\">Outcome<strong class=\"" + outcomeClass + "\">" + outcomeText + "</strong></div>" +
          "<div class=\"metric\">Experiment Set<strong>" + escapeHtml(report.spec.fileName) + "</strong></div>" +
          "<div class=\"metric\">Experiment Name<strong>" + escapeHtml(report.spec.fuzzerName) + "</strong></div>" +
          "<div class=\"metric\">Attack Mode<strong>" + escapeHtml(attack.attackMode || "n/a") + "</strong></div>" +
          "<div class=\"metric\">Proposal Target Selection<strong>" + escapeHtml(attack.priorityMode || "highest") + "</strong></div>" +
          "<div class=\"metric\">Delivery Target Selection<strong>" + escapeHtml(attack.targetMode || "n/a") + "</strong></div>" +
          "<div class=\"metric\">Global Comm Overhead<strong>" + (attack.upStreamTickDelay || 0) + " ticks</strong></div>" +
          "<div class=\"metric\">Decision Window<strong>" + (attack.decisionWindowTicks || 0) + " ticks</strong></div>" +
          "<div class=\"metric\">80% Threshold Hold<strong>" + escapeHtml(consensusThresholdDisplay(report.spec.nodesCount)) + "</strong></div>" +
          "<div class=\"metric\">Filter Threshold Target<strong>" + escapeHtml(filterQuorumDisplay(attack.targetMode, attack.quorumSize, report.spec.nodesCount)) + "</strong></div>" +
          "<div class=\"metric\">Accelerate Clock<strong>" + report.initialization.accelerateClock + "</strong></div>" +
          "<div class=\"metric\">Observed Round/Periods<strong>" + (attack.observedRounds || 0) + "</strong></div>" +
          "<div class=\"metric\">Applicable Round/Periods<strong>" + (attack.applicableRounds || 0) + "</strong></div>" +
          "<div class=\"metric\">Attack Pre-Recovery Rounds<strong>" + report.runResult.preRecoveryLowRound + " - " + report.runResult.preRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Benign Pre-Recovery Rounds<strong>" + report.runResult.benignPreRecoveryLowRound + " - " + report.runResult.benignPreRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Post-Recovery Rounds<strong>" + report.runResult.postRecoveryLowRound + " - " + report.runResult.postRecoveryHighRound + "</strong></div>" +
          "<div class=\"metric\">Network Stalled<strong>" + report.runResult.networkStalled + "</strong></div>" +
        "</div>";
    }

    function renderFilterConfig(report) {
      configPanel.hidden = false;
      const config = parseRawConfig(report.spec.rawJSON);
      const filter = firstFilter(config);
      const rows = [
        ["Filter", filter.Name || "unknown", "Network filter factory invoked by this JSON."],
        ["AttackMode", filter.AttackMode || "equivocate", "equivocate creates an alternate valid-looking branch; partial-delivery only withholds/delivers the original proposal."],
        ["ProposalTargetSelection", filter.ProposalTargetSelection || "highest", "Which proposers become attack targets after priority ordering is known."],
		["DeadlineAware", String(!!filter.DeadlineAware), "Whether attacked messages are scheduled relative to the proposal-freeze timeout."],
		["GlobalCommOverheadTicks", String(filter.GlobalCommOverheadTicks || 0), "Fixed delay applied by the custom filter model on sender egress and recipient ingress."],
        ["DeliveryTargetSelection", deliveryLabel(filter.DeliveryTargetSelection), "How the attacked proposal is distributed: half split or threshold-sized sets."],
        ["DecisionWindowTicks", String(filter.DecisionWindowTicks || 0), "How long the filter waits to collect proposer priorities before deciding targets."],
        ["ThresholdHold80Pct", consensusThresholdDisplay(config.NodesCount), "Run-level 80% hold used when selecting threshold-delivery recipients under equal node stake."],
		["QuorumSize", String(filter.QuorumSize || consensusThreshold(config.NodesCount)), "Derived from the 80% threshold hold and recorded in raw JSON; 50% delivery does not use it for recipient selection."]
      ].map((row) =>
        "<tr><td><code>" + escapeHtml(row[0]) + "</code></td><td>" + escapeHtml(row[1]) + "</td><td>" + escapeHtml(row[2]) + "</td></tr>"
      ).join("");
      configPanel.innerHTML =
        "<div class=\"section-kicker\">Filter configuration</div>" +
        "<h2>ConfigurableProposerEquivocationFilter</h2>" +
        "<div class=\"filter-pills\">" + filterSummaryPills(config) + "</div>" +
        "<div class=\"table-wrap\" style=\"margin-top:14px;\"><table class=\"config-table\"><thead><tr><th>Knob</th><th>Value</th><th>Meaning</th></tr></thead><tbody>" +
        rows +
        "</tbody></table></div>";
    }

    function shortValue(value) {
      if (!value) return "";
      return value.length > 16 ? value.slice(0, 8) + "..." + value.slice(-6) : value;
    }

    function codeShort(value) {
      return "<code>" + escapeHtml(shortValue(value || "")) + "</code>";
    }

    function finalizationPhaseCell(phase) {
      if (phase === "Pre-recovery") {
        return "Pre-recovery<br><span class=\"muted\">during attack</span>";
      }
      if (phase === "Post-recovery") {
        return "Post-recovery<br><span class=\"muted\">after filter removal</span>";
      }
      return escapeHtml(phase || "Not finalized");
    }

    function asArray(value) {
      return Array.isArray(value) ? value : [];
    }

    function estimatedAgreementArrivalTick(round, attack) {
      const overhead = Number(attack.upStreamTickDelay) || 0;
      return (Number(round.releaseTick) || 0) + (2 * overhead);
    }

    function deadlineGapTicks(round, attack) {
      if (!round.proposalDeadlineTick) {
        return "";
      }
      return Number(round.proposalDeadlineTick) - estimatedAgreementArrivalTick(round, attack);
    }

    function renderLedger(report) {
      ledger.hidden = false;
      const ledgerState = report.ledger || {};
      const nodeIDs = asArray(ledgerState.nodeIDs);
      const ledgerRounds = asArray(ledgerState.rounds);
      const headerCells = nodeIDs.map((nodeID) => "<th>Node " + nodeID + "</th>").join("");
      const rows = ledgerRounds.map((round) => {
        const cells = asArray(round.cells).map((cell) => {
          if (!cell.present) {
            return "<td><span class=\"chip\">missing</span></td>";
          }
          return "<td>" +
            "<span class=\"chip\">" + escapeHtml(shortValue(cell.digest)) + "</span><br>" +
            "<code>" + escapeHtml(shortValue(cell.proposer)) + "</code>" +
          "</td>";
        }).join("");
        return "<tr>" +
          "<td>" + round.round + "</td>" +
          "<td>" + escapeHtml(round.phase) + "</td>" +
          "<td>" + escapeHtml(round.status) + "</td>" +
          cells +
        "</tr>";
      }).join("");
      const bodyRows = rows || "<tr><td colspan=\"" + (3 + nodeIDs.length) + "\"><span class=\"muted\">No committed ledger rows were captured for this run.</span></td></tr>";
      ledger.innerHTML =
        "<h2>Ledger State</h2>" +
        "<p>Each row is a committed round and each node column shows the committed block digest and proposer from that node's ledger. This is the concrete ledger view, not the derived round-stat summary.</p>" +
        "<div class=\"table-wrap\"><table class=\"ledger-table\"><thead><tr><th>Round</th><th>Phase</th><th>Status</th>" +
        headerCells +
        "</tr></thead><tbody>" +
        bodyRows +
        "</tbody></table></div>";
    }

	function renderAttackRounds(report) {
		attackRounds.hidden = false;
      const runResult = report.runResult || {};
      const attack = report.attack || {};
		const allAttackRounds = asArray(attack.rounds);
		const preRecoveryStart = Number(runResult.startHighRound) || Number(runResult.preRecoveryLowRound) || 0;
		const ledgerPreRecoveryHigh = Number(runResult.preRecoveryHighRound) || 0;
		const observedAttackHigh = allAttackRounds.reduce((highest, round) => Math.max(highest, Number(round.round) || 0), preRecoveryStart) + 1;
		const useObservedRange = ledgerPreRecoveryHigh <= preRecoveryStart && observedAttackHigh > preRecoveryStart;
		const preRecoveryHigh = useObservedRange ? observedAttackHigh : ledgerPreRecoveryHigh;
		const preRecoveryRounds = allAttackRounds.filter((round) => {
			const roundNumber = Number(round.round) || 0;
			return roundNumber >= preRecoveryStart && (preRecoveryHigh === 0 || roundNumber < preRecoveryHigh);
		});
      const rows = preRecoveryRounds.map((round) => {
        const proposers = asArray(round.proposers);
        const priorityRanking = proposers
          .slice()
          .sort((a, b) => (a.priorityRank || 0) - (b.priorityRank || 0))
          .map((proposer) => "Node " + proposer.sourceNode + ": " + proposer.priorityRank)
          .join(", ");
        const priorityRankBySource = new Map(proposers.map((proposer) => [Number(proposer.sourceNode), proposer.priorityRank]));
	        const softVoteTargets = (round.softVoteTargets || [])
	          .slice()
	          .sort((a, b) => a.node - b.node)
	          .map((target) => {
            const rank = priorityRankBySource.get(Number(target.proposalSource));
            const rankText = target.matched && rank ? "<br><span class=\"muted\">rank " + rank + "</span>" : "";
            const source = target.matched ? "held source " + target.proposalSource + " / " + target.proposalBranch : "no held proposal";
            return "<span class=\"chip soft-target" + (target.matched ? "" : " unmatched") + "\">" +
              "node " + target.node +
              "<br>" + escapeHtml(source) +
              rankText +
              "<br>block " + codeShort(target.proposalDigest || "") +
              "<br><span class=\"muted\">tick " + target.tick + "</span>" +
            "</span>";
	          })
	          .join("");
	        const softVoteTargetsCell = softVoteTargets || "<span class=\"muted\">no held proposal views observed</span>";
	        const frozenTargets = (round.frozenTargets || [])
	          .slice()
	          .sort((a, b) => a.node - b.node)
	          .map((target) => {
	            const source = target.matched ? "source " + target.proposalSource + " / " + target.proposalBranch : "unmatched";
	            return "<span class=\"chip soft-target" + (target.matched ? " finalized" : " unmatched") + "\">" +
	              "node " + target.node +
	              "<br>" + escapeHtml(source) +
	              "<br>block " + codeShort(target.proposalDigest || "") +
	            "</span>";
	          })
	          .join("");
	        const frozenTargetsCell = frozenTargets || "<span class=\"muted\">none observed</span>";
	        const chips = proposers.map((proposer) =>
	          "<span class=\"chip" +
            (proposer.isHighest ? " attacked" : "") +
            (round.finalizedDigest && proposer.blockDigest === round.finalizedDigest ? " finalized" : "") +
          "\">" +
            "node " + proposer.sourceNode +
            (proposer.isHighest ? " / attacked" : "") +
            (round.finalizedDigest && proposer.blockDigest === round.finalizedDigest ? " / finalized" : "") +
            "<br>header <code>" + escapeHtml(shortValue(proposer.blockHeaderProposer || "")) + "</code>" +
            "<br>block " + codeShort(proposer.blockDigest || "") +
            "<br>prio cred <code>" + escapeHtml(shortValue(proposer.lowestOutputDigest)) + "</code>" +
          "</span>"
        ).join("");
        const estimatedArrival = estimatedAgreementArrivalTick(round, attack);
        const deadlineGap = deadlineGapTicks(round, attack);
        return "<tr>" +
          "<td><div class=\"soft-targets\">" + frozenTargetsCell + "</div></td>" +
          "<td><div class=\"soft-targets\">" + softVoteTargetsCell + "</div></td>" +
          "<td>" + chips + "</td>" +
          "<td>" + escapeHtml(priorityRanking) + "</td>" +
          "<td>" + round.round + "</td>" +
          "<td>" + round.period + "</td>" +
          "<td>" + finalizationPhaseCell(round.finalizedPhase) + "</td>" +
          "<td>" + round.proposerCount + "</td>" +
          "<td>" + round.applicable + "</td>" +
          "<td>" + round.highestSource + "</td>" +
          "<td class=\"winner-label address-cell\">" + codeShort(round.highestSender || "") + "</td>" +
          "<td class=\"finalized-label address-cell\">" + codeShort(round.finalizedBlockHeaderProposer || "") + "</td>" +
          "<td class=\"finalized-label address-cell\">" + codeShort(round.finalizedProposer || "") + "</td>" +
          "<td>" + (round.finalizedObserved ? "Yes" : (round.finalized ? "No" : "")) + "</td>" +
          "<td>" + (round.finalizedRank || "") + "</td>" +
          "<td>" + round.firstSeenTick + "</td>" +
          "<td>" + round.decisionTick + "</td>" +
          "<td>" + round.releaseTick + "</td>" +
          "<td>" + (round.proposalDeadlineTick || "") + "</td>" +
          "<td>" + estimatedArrival + "</td>" +
          "<td>" + deadlineGap + "</td>" +
        "</tr>";
      }).join("");
		const preRecoveryRange = "[" + preRecoveryStart + ", " + preRecoveryHigh + ")";
		const rangeNote = useObservedRange
			? " The ledger did not advance in pre-recovery, so this table falls back to observed filter telemetry rather than hiding non-finalized rounds."
			: "";
		const emptyReason = allAttackRounds.length === 0
			? "No attack telemetry rounds were captured by the filter."
			: "No attack telemetry rounds fell inside the pre-recovery range " + preRecoveryRange + ".";
      const emptyRows = rows || "<tr><td colspan=\"21\"><span class=\"muted\">" + emptyReason + "</span></td></tr>";
	      attackRounds.innerHTML =
	        "<h2>Attack Telemetry</h2>" +
	        "<p>Showing only pre-recovery attack rounds " + preRecoveryRange + "." + rangeNote + " Only round/periods with at least two distinct proposers are marked as applicable. Brown marks the attacked priority proposer. Green marks finalized/frozen values. Frozen targets come from agreement ProposalFrozen trace events; node-held highest proposals are the best filter-boundary proposal payload each node had by the proposal-freeze timeout, so they are shown even when the round never finalizes. The hashes labeled block are proposal block digests; prio cred is the VRF credential digest used for proposer priority. The ledger finalization phase is annotated after the full run; Post-recovery means the round appeared only after the attack filter was removed. Deadline-aware release targets arrival one tick before the proposal-freeze timeout after both global communication-overhead passes.</p>" +
        "<div class=\"table-wrap\"><table class=\"attack-table\"><thead><tr><th>Frozen Targets</th><th>Node-Held Highest Proposal At Freeze</th><th>Observed Proposers</th><th>Priority Ranking</th><th>Round</th><th>Period</th><th>Ledger Finalization Phase</th><th>Proposers</th><th>Applicable</th><th>Selected Source</th><th>Attacked Priority Proposer</th><th>Finalized Block Header Proposer</th><th>Matched Observed Header Proposer</th><th>Finalized Observed?</th><th>Finalized Rank</th><th>First Seen Tick</th><th>Decision Tick</th><th>Release Tick</th><th>Proposal Freeze Tick</th><th>Estimated Payload Arrival Tick</th><th>Freeze Gap</th></tr></thead><tbody>" +
	        emptyRows +
        "</tbody></table></div>";
    }

    function renderChecks(report) {
      checks.hidden = false;
      const validation = report.validation || {};
      const checkRows = asArray(validation.checks).map((check) => {
        const className = check.passed ? "pass" : "fail";
        const outcome = check.passed ? "PASS" : "FAIL";
        return "<tr>" +
          "<td><code>" + escapeHtml(check.name) + "</code></td>" +
          "<td>" + escapeHtml(check.actual) + "</td>" +
          "<td>" + escapeHtml(check.expected) + "</td>" +
          "<td class=\"" + className + "\">" + outcome + "</td>" +
        "</tr>";
      }).join("");
      const bodyRows = checkRows || "<tr><td colspan=\"4\"><span class=\"muted\">No validator checks were returned.</span></td></tr>";
      checks.innerHTML =
        "<h2>Validator Checks</h2>" +
        "<div class=\"table-wrap\"><table class=\"checks-table\"><thead><tr><th>Check</th><th>Actual</th><th>Expected</th><th>Passed</th></tr></thead><tbody>" +
        bodyRows +
        "</tbody></table></div>";
    }

    function renderRaw(report) {
      raw.hidden = false;
      raw.innerHTML =
        "<h2>Raw Config</h2>" +
        "<pre>" + escapeHtml(report.spec.rawJSON) + "</pre>";
    }

    async function generateConfig() {
      const params = new URLSearchParams();
      params.set("attackMode", attackModeSelect.value);
      params.set("proposalTargetSelection", proposalTargetSelect.value);
      params.set("deadlineAware", deadlineAwareSelect.value);
      params.set("globalCommOverheadTicks", globalOverheadInput.value || "1");
      params.set("deliveryTargetSelection", deliveryTargetSelect.value);
      params.set("decisionWindowTicks", decisionWindowInput.value || "0");
      params.set("nodesCount", nodesCountInput.value || "10");
      params.set("networkRunTicks", runTicksInput.value || "160");
      params.set("networkRecoverTicks", recoverTicksInput.value || "160");
      const response = await fetch("/api/advanced-config?" + params.toString());
      if (!response.ok) {
        status.textContent = await response.text();
        return;
      }
      const config = await response.json();
      generatedConfig = config;
      runGeneratedConfigBtn.disabled = false;
      configPanel.hidden = false;
      configPanel.innerHTML =
        "<div class=\"section-kicker\">Generated filter</div>" +
        "<h2>Custom Config Preview</h2>" +
        "<div class=\"filter-pills\">" + filterSummaryPills(config) + "</div>";
      raw.hidden = false;
      raw.innerHTML =
        "<h2>Generated Config</h2>" +
        "<p class=\"muted\">Generated from the consolidated proposer-attack filter configurator.</p>" +
        "<pre>" + escapeHtml(JSON.stringify(config, null, 2)) + "</pre>";
      status.textContent = "Generated configurable proposer-attack JSON. Ready to run.";
    }

    function renderRunReport(report) {
      renderSummary(report);
      renderFilterConfig(report);
      renderAttackRounds(report);
      renderChecks(report);
      renderRaw(report);
      renderLedger(report);
    }

    async function runInspection() {
      const name = select.value;
      if (!name) return;
      runBtn.disabled = true;
      runGeneratedConfigBtn.disabled = true;
      status.textContent = "Starting " + name + "...";
      startStatusPolling();
      try {
        const response = await fetch("/api/advanced-run?name=" + encodeURIComponent(name), { method: "POST" });
        if (!response.ok) {
          status.textContent = await response.text();
          return;
        }
        const report = await response.json();
        renderRunReport(report);
        const url = new URL(window.location.href);
        url.searchParams.set("fuzzer", name);
        url.searchParams.delete("generated");
        window.history.replaceState({}, "", url);
        status.textContent = "Completed " + name + " with " + (report.passed ? "PASS" : "FAIL") + ".";
      } catch (err) {
        status.textContent = err && err.message ? err.message : "Run failed.";
      } finally {
        if (statusPoll) {
          clearInterval(statusPoll);
          statusPoll = null;
        }
        runBtn.disabled = false;
        runGeneratedConfigBtn.disabled = !generatedConfig;
      }
    }

    async function runGeneratedInspection() {
      if (!generatedConfig) {
        await generateConfig();
      }
      if (!generatedConfig) return;
      const name = generatedConfig.FuzzerName || "generated config";
      runBtn.disabled = true;
      runGeneratedConfigBtn.disabled = true;
      generateConfigBtn.disabled = true;
      status.textContent = "Starting generated config " + name + "...";
      startStatusPolling();
      try {
        const response = await fetch("/api/advanced-run?generated=true", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(generatedConfig),
        });
        if (!response.ok) {
          status.textContent = await response.text();
          return;
        }
        const report = await response.json();
        renderRunReport(report);
        const url = new URL(window.location.href);
        url.searchParams.delete("fuzzer");
        url.searchParams.set("generated", "true");
        window.history.replaceState({}, "", url);
        status.textContent = "Completed generated config " + name + " with " + (report.passed ? "PASS" : "FAIL") + ".";
      } catch (err) {
        status.textContent = err && err.message ? err.message : "Generated config run failed.";
      } finally {
        if (statusPoll) {
          clearInterval(statusPoll);
          statusPoll = null;
        }
        runBtn.disabled = false;
        generateConfigBtn.disabled = false;
        runGeneratedConfigBtn.disabled = !generatedConfig;
      }
    }

    select.addEventListener("change", syncControlsFromSelectedFixture);
    deliveryTargetSelect.addEventListener("change", updateQuorumControlState);
    nodesCountInput.addEventListener("input", updateQuorumControlState);
    runBtn.addEventListener("click", runInspection);
    runGeneratedConfigBtn.addEventListener("click", () => {
      runGeneratedInspection().catch((err) => {
        status.textContent = err && err.message ? err.message : "Generated config run failed.";
      });
    });
    generateConfigBtn.addEventListener("click", () => {
      generateConfig().catch((err) => {
        status.textContent = err && err.message ? err.message : "Config generation failed.";
      });
    });
    loadFuzzers().catch((err) => {
      status.textContent = err.message;
    });
  </script>
</body>
</html>`))
