// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// This file is part of go-algorand
//
// go-algorand is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// go-algorand is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with go-algorand.  If not, see <https://www.gnu.org/licenses/>.

package fuzzer

import (
	"fmt"
	"os"
	"runtime/pprof"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/data/basics"
)

type ValidatorConfig struct {
	NetworkRunTicks     int
	NetworkRecoverTicks int
}

type Validator struct {
	config    *ValidatorConfig
	runResult *RunResult
	tb        testing.TB
}

func MakeValidator(conf *ValidatorConfig, tb testing.TB) *Validator {
	return &Validator{
		config: conf,
		tb:     tb,
	}
}

func (v *Validator) Go(netConfig *FuzzerConfig) {
	v.runResult = benignBaselineRunResult(netConfig, v.config)

	network := MakeFuzzer(*netConfig)
	require.NotNil(v.tb, network)

	defer func() {
		if r := recover(); r != nil {
			network.DumpQueues()
		}
	}()

	network.Start()
	//_, runRes := network.Run(v.config.NetworkRunDuration /*time.Millisecond*5000*/, time.Millisecond*3000, time.Second)
	_, attackRunResult := network.Run(v.config.NetworkRunTicks, v.config.NetworkRecoverTicks, 100)
	v.runResult.StartLowRound = attackRunResult.StartLowRound
	v.runResult.StartHighRound = attackRunResult.StartHighRound
	v.runResult.PreRecoveryLowRound = attackRunResult.PreRecoveryLowRound
	v.runResult.PreRecoveryHighRound = attackRunResult.PreRecoveryHighRound
	v.runResult.PostRecoveryLowRound = attackRunResult.PostRecoveryLowRound
	v.runResult.PostRecoveryHighRound = attackRunResult.PostRecoveryHighRound
	v.runResult.NetworkStalled = attackRunResult.NetworkStalled
	v.runResult.PreRecoveryRoundStats = attackRunResult.PreRecoveryRoundStats
	v.runResult.PostRecoveryRoundStats = attackRunResult.PostRecoveryRoundStats

	v.CheckNetworkStalled()
	v.CheckNoSafetyViolation()
	network.Shutdown()
	v.CheckNetworkRecovery()
}

func (v *Validator) CheckNetworkStalled() {
	if v.runResult.NetworkStalled {
		pprof.Lookup("goroutine").WriteTo(os.Stdout, 1)
		require.Failf(v.tb, "No network activity detected", "Network has stalled.")
		os.Exit(1)
		return
	}
}

func (v *Validator) CheckNetworkRecovery() {
	if v.config.NetworkRecoverTicks <= 0 {
		return
	}
	require.Truef(v.tb, (v.runResult.PostRecoveryHighRound-v.runResult.PostRecoveryLowRound <= 1),
		"Initial Rounds %d-%d\nBenign Pre-Recovery Rounds %d-%d\nBenign Post-Recovery Rounds %d-%d\nExpected Benign Committed Rounds %d (high round %d, stalled=%t)\nPre Recovery Rounds %d-%d\nPost Recovery Rounds %d-%d\nPost Recovery Summary %s",
		v.runResult.StartLowRound, v.runResult.StartHighRound,
		v.runResult.BenignPreRecoveryLowRound, v.runResult.BenignPreRecoveryHighRound,
		v.runResult.BenignPostRecoveryLowRound, v.runResult.BenignPostRecoveryHighRound,
		v.runResult.BenignExpectedCommittedRounds, v.runResult.BenignExpectedHighRound, v.runResult.BenignBaselineStalled,
		v.runResult.PreRecoveryLowRound, v.runResult.PreRecoveryHighRound,
		v.runResult.PostRecoveryLowRound, v.runResult.PostRecoveryHighRound,
		formatRoundStatsSummary(v.runResult.StartHighRound, v.runResult.PostRecoveryHighRound, v.runResult.PostRecoveryRoundStats),
	)
	require.NotEqualf(v.tb, int(v.runResult.PreRecoveryHighRound), int(v.runResult.PostRecoveryHighRound),
		"Initial Rounds %d-%d\nBenign Pre-Recovery Rounds %d-%d\nBenign Post-Recovery Rounds %d-%d\nExpected Benign Committed Rounds %d (high round %d, stalled=%t)\nPre Recovery Rounds %d-%d\nPost Recovery Rounds %d-%d\nPost Recovery Summary %s",
		v.runResult.StartLowRound, v.runResult.StartHighRound,
		v.runResult.BenignPreRecoveryLowRound, v.runResult.BenignPreRecoveryHighRound,
		v.runResult.BenignPostRecoveryLowRound, v.runResult.BenignPostRecoveryHighRound,
		v.runResult.BenignExpectedCommittedRounds, v.runResult.BenignExpectedHighRound, v.runResult.BenignBaselineStalled,
		v.runResult.PreRecoveryLowRound, v.runResult.PreRecoveryHighRound,
		v.runResult.PostRecoveryLowRound, v.runResult.PostRecoveryHighRound,
		formatRoundStatsSummary(v.runResult.StartHighRound, v.runResult.PostRecoveryHighRound, v.runResult.PostRecoveryRoundStats),
	)
	if v.runResult.PreRecoveryHighRound != v.runResult.PreRecoveryLowRound {
		// network got disputed by the filters.
		fmt.Printf("%v partitioned the network ( %d - %d ), but recovered correctly reaching round %d\n", v.tb.Name(), v.runResult.PreRecoveryLowRound, v.runResult.PreRecoveryHighRound, v.runResult.PostRecoveryHighRound)
	} else {
		if v.runResult.PreRecoveryHighRound == v.runResult.StartLowRound {
			fmt.Printf("%v stalled the network, and the network reached round %d\n", v.tb.Name(), v.runResult.PostRecoveryHighRound)
		} else {
			fmt.Printf("%v did not partition the network, and the network reached round %d\n", v.tb.Name(), v.runResult.PostRecoveryHighRound)
		}
	}
}

func (v *Validator) CheckNoSafetyViolation() {
	require.Emptyf(v.tb, v.runResult.PreRecoveryRoundStats.ConflictingRounds,
		"Detected conflicting certified blocks before recovery.\nBenign Pre-Recovery Rounds %d-%d\nBenign Post-Recovery Rounds %d-%d\nExpected Benign Committed Rounds %d (high round %d, stalled=%t)\nPre Recovery Summary %s",
		v.runResult.BenignPreRecoveryLowRound, v.runResult.BenignPreRecoveryHighRound,
		v.runResult.BenignPostRecoveryLowRound, v.runResult.BenignPostRecoveryHighRound,
		v.runResult.BenignExpectedCommittedRounds, v.runResult.BenignExpectedHighRound, v.runResult.BenignBaselineStalled,
		formatRoundStatsSummary(v.runResult.StartHighRound, v.runResult.PreRecoveryHighRound, v.runResult.PreRecoveryRoundStats),
	)
}

func benignBaselineRunResult(netConfig *FuzzerConfig, validatorCfg *ValidatorConfig) *RunResult {
	result := &RunResult{}
	benignConfig := makeBenignBaselineConfig(netConfig)
	network := MakeFuzzer(*benignConfig)
	if network == nil {
		result.BenignBaselineStalled = true
		return result
	}
	defer network.Shutdown()

	network.Start()
	_, baselineRunResult := network.Run(validatorCfg.NetworkRunTicks, validatorCfg.NetworkRecoverTicks, 100)
	result.BenignPreRecoveryLowRound = baselineRunResult.PreRecoveryLowRound
	result.BenignPreRecoveryHighRound = baselineRunResult.PreRecoveryHighRound
	result.BenignPostRecoveryLowRound = baselineRunResult.PostRecoveryLowRound
	result.BenignPostRecoveryHighRound = baselineRunResult.PostRecoveryHighRound
	result.BenignExpectedHighRound = baselineRunResult.PreRecoveryHighRound
	if baselineRunResult.PreRecoveryHighRound >= baselineRunResult.StartHighRound {
		result.BenignExpectedCommittedRounds = uint64(baselineRunResult.PreRecoveryHighRound - baselineRunResult.StartHighRound)
	}
	result.BenignBaselineStalled = baselineRunResult.NetworkStalled
	return result
}

func makeBenignBaselineConfig(netConfig *FuzzerConfig) *FuzzerConfig {
	clonedFilters := make([]NetworkFilterFactory, 0, len(netConfig.Filters))
	for _, filter := range netConfig.Filters {
		switch filter.(type) {
		case *AdvancedPriorityProposerEquivocationDelayFilter:
			continue
		case *AdvancedPriorityProposerEquivocationFilter:
			priorityFilter := filter.(*AdvancedPriorityProposerEquivocationFilter)
			if priorityFilter.globalCommOverheadTicks > 0 {
				clonedFilters = append(clonedFilters, &AdvancedPriorityProposerEquivocationFilter{
					attackMode:              attackModeBenign,
					globalCommOverheadTicks: priorityFilter.globalCommOverheadTicks,
				})
			}
		case *ProposerSilenceFilter:
			clonedFilters = append(clonedFilters, &ProposerSilenceFilter{
				rogueNodePercentage: 0,
			})
		case *DropMessageFilter:
			continue
		default:
			clonedFilters = append(clonedFilters, filter)
		}
	}

	clonedOnlineNodes := append([]bool(nil), netConfig.OnlineNodes...)
	return &FuzzerConfig{
		FuzzerName:               netConfig.FuzzerName + "-benign-baseline",
		NodesCount:               netConfig.NodesCount,
		OnlineNodes:              clonedOnlineNodes,
		Filters:                  clonedFilters,
		LogLevel:                 netConfig.LogLevel,
		DisableTraces:            true,
		DisableClockAcceleration: netConfig.DisableClockAcceleration || filtersDisableClockAcceleration(netConfig.Filters),
	}
}

func TestBenignBaselineConfigPreservesAdvancedGlobalCommOverhead(t *testing.T) {
	netConfig := &FuzzerConfig{
		FuzzerName:  "advanced-priority",
		NodesCount:  4,
		OnlineNodes: []bool{true, true, true, true},
		Filters: []NetworkFilterFactory{
			&AdvancedPriorityProposerEquivocationFilter{
				attackMode:              attackModePartialDelivery,
				deadlineAware:           true,
				globalCommOverheadTicks: 3,
			},
		},
	}

	baseline := makeBenignBaselineConfig(netConfig)

	require.Len(t, baseline.Filters, 1)
	filter, ok := baseline.Filters[0].(*AdvancedPriorityProposerEquivocationFilter)
	require.True(t, ok)
	require.Equal(t, attackModeBenign, filter.attackMode)
	require.Equal(t, 3, filter.globalCommOverheadTicks)
	require.False(t, filter.deadlineAware)
	require.Equal(t, "advanced-priority-benign-baseline", baseline.FuzzerName)
	require.Equal(t, []bool{true, true, true, true}, baseline.OnlineNodes)
}

func TestBenignBaselineConfigDropsAdvancedFilterWithoutGlobalCommOverhead(t *testing.T) {
	netConfig := &FuzzerConfig{
		FuzzerName: "advanced-priority",
		NodesCount: 4,
		Filters: []NetworkFilterFactory{
			&AdvancedPriorityProposerEquivocationFilter{
				attackMode: attackModePartialDelivery,
			},
		},
	}

	baseline := makeBenignBaselineConfig(netConfig)

	require.Empty(t, baseline.Filters)
}

func formatRounds(rounds []basics.Round) string {
	if len(rounds) == 0 {
		return "[]"
	}
	return fmt.Sprint(rounds)
}

func formatRoundDigestMap(roundDigests map[basics.Round][]string) string {
	if len(roundDigests) == 0 {
		return "{}"
	}
	rounds := make([]int, 0, len(roundDigests))
	for round := range roundDigests {
		rounds = append(rounds, int(round))
	}
	sort.Ints(rounds)
	result := "{"
	for i, round := range rounds {
		if i > 0 {
			result += ", "
		}
		result += fmt.Sprintf("%d:%v", round, roundDigests[basics.Round(round)])
	}
	result += "}"
	return result
}

func formatRoundStatsSummary(startHighRound, phaseHighRound basics.Round, stats RoundAgreementStats) string {
	noCommittedRounds := phaseHighRound <= 1
	noProgress := phaseHighRound == startHighRound
	return fmt.Sprintf("NoCommittedRounds=%t, NoProgress=%t, ApplicableRounds=%s, NoAgreementRounds=%s, MissingRounds=%s, ConflictingRounds=%s, ConflictingDigests=%s",
		noCommittedRounds,
		noProgress,
		formatRounds(stats.InspectedRounds),
		formatRounds(stats.NoAgreementRounds),
		formatRounds(stats.MissingRounds),
		formatRounds(stats.ConflictingRounds),
		formatRoundDigestMap(stats.ConflictingDigests),
	)
}
