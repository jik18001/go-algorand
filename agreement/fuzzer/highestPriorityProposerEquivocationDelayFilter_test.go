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
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/algorand/go-deadlock"
	"github.com/stretchr/testify/require"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/config"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/protocol"
)

const (
	highestPriorityTargetHalf   = "half"
	highestPriorityTargetQuorum = "quorum"
	priorityModeHighest         = "highest"
	priorityModeLowest          = "lowest"
	priorityBranchOriginal      = "original"
	priorityBranchAlternate     = "alternate"
)

type AdvancedPriorityProposerEquivocationDelayFilter struct {
	NetworkFilter
	NetworkFilterFactory

	upstream   UpstreamFilter
	downstream DownstreamFilter

	nodeID              int
	fuzzer              *Fuzzer
	delayTicks          int
	upStreamTickDelay   int
	decisionWindowTicks int
	quorumSize          int
	targetMode          string
	priorityMode        string

	currentTick int
	pending     []highestPriorityPendingMessage
	shared      *highestPriorityEquivocationSharedState
}

type advancedPriorityProposerEquivocationDelayFilterJSON struct {
	Name                string
	DelayTicks          int
	UpStreamTickDelay   int
	DecisionWindowTicks int
	QuorumSize          int
	TargetMode          string
	PriorityMode        string
}

type highestPriorityRoundKey struct {
	Round  basics.Round
	Period uint64
}

type highestPrioritySelector struct {
	_struct struct{} `codec:""`

	Seed   committee.Seed `codec:"seed"`
	Round  basics.Round   `codec:"rnd"`
	Period period         `codec:"per"`
	Step   step           `codec:"step"`
}

type highestPriorityObservedProposal struct {
	SourceNode           int
	Sender               basics.Address
	BlockHeaderProposer  basics.Address
	Credential           committee.Credential
	BlockDigest          crypto.Digest
	AlternateBlockDigest crypto.Digest
}

type highestPrioritySoftVoteTarget struct {
	Node           int
	Tick           int
	VoteSender     basics.Address
	ProposalDigest crypto.Digest
}

type highestPriorityLocalProposalView struct {
	Node           int
	Tick           int
	Sender         basics.Address
	Credential     committee.Credential
	ProposalDigest crypto.Digest
}

type highestPriorityRoundState struct {
	FirstSeenTick        int
	DecisionTick         int
	ReleaseTick          int
	ProposalDeadlineTick int
	Decided              bool
	Applicable           bool
	HighestSource        int
	HighestSender        basics.Address
	Observed             map[basics.Address]highestPriorityObservedProposal
	LocalViews           map[int]map[basics.Address]highestPriorityLocalProposalView
}

type highestPriorityInspectorRoundProposer struct {
	SourceNode           int    `json:"sourceNode"`
	Sender               string `json:"sender"`
	BlockHeaderProposer  string `json:"blockHeaderProposer"`
	LowestOutputDigest   string `json:"lowestOutputDigest"`
	BlockDigest          string `json:"blockDigest"`
	AlternateBlockDigest string `json:"alternateBlockDigest"`
	PriorityRank         int    `json:"priorityRank"`
	IsHighest            bool   `json:"isHighest"`
}

type highestPriorityInspectorSoftVoteTarget struct {
	Node           int    `json:"node"`
	Tick           int    `json:"tick"`
	VoteSender     string `json:"voteSender"`
	ProposalDigest string `json:"proposalDigest"`
	ProposalSource int    `json:"proposalSource"`
	ProposalBranch string `json:"proposalBranch"`
	Matched        bool   `json:"matched"`
}

type highestPriorityInspectorFrozenTarget struct {
	Node           int    `json:"node"`
	ProposalDigest string `json:"proposalDigest"`
	ProposalSource int    `json:"proposalSource"`
	ProposalBranch string `json:"proposalBranch"`
	Matched        bool   `json:"matched"`
}

type highestPriorityInspectorRound struct {
	Round                        uint64                                   `json:"round"`
	Period                       uint64                                   `json:"period"`
	FirstSeenTick                int                                      `json:"firstSeenTick"`
	DecisionTick                 int                                      `json:"decisionTick"`
	ReleaseTick                  int                                      `json:"releaseTick"`
	ProposalDeadlineTick         int                                      `json:"proposalDeadlineTick"`
	Applicable                   bool                                     `json:"applicable"`
	HighestSource                int                                      `json:"highestSource"`
	HighestSender                string                                   `json:"highestSender"`
	ProposerCount                int                                      `json:"proposerCount"`
	Finalized                    bool                                     `json:"finalized"`
	FinalizedPhase               string                                   `json:"finalizedPhase"`
	FinalizedProposer            string                                   `json:"finalizedProposer"`
	FinalizedBlockHeaderProposer string                                   `json:"finalizedBlockHeaderProposer"`
	FinalizedDigest              string                                   `json:"finalizedDigest"`
	FinalizedObserved            bool                                     `json:"finalizedObserved"`
	FinalizedSource              int                                      `json:"finalizedSource"`
	FinalizedRank                int                                      `json:"finalizedRank"`
	SoftVoteTargets              []highestPriorityInspectorSoftVoteTarget `json:"softVoteTargets"`
	FrozenTargets                []highestPriorityInspectorFrozenTarget   `json:"frozenTargets"`
	Proposers                    []highestPriorityInspectorRoundProposer  `json:"proposers"`
}

type highestPriorityInspectorSnapshot struct {
	Enabled             bool                            `json:"enabled"`
	TargetMode          string                          `json:"targetMode"`
	PriorityMode        string                          `json:"priorityMode"`
	AttackMode          string                          `json:"attackMode"`
	DelayTicks          int                             `json:"delayTicks"`
	UpStreamTickDelay   int                             `json:"upStreamTickDelay"`
	DecisionWindowTicks int                             `json:"decisionWindowTicks"`
	QuorumSize          int                             `json:"quorumSize"`
	ObservedRounds      int                             `json:"observedRounds"`
	ApplicableRounds    int                             `json:"applicableRounds"`
	Rounds              []highestPriorityInspectorRound `json:"rounds"`
}

type highestPriorityEquivocationSharedState struct {
	deadlock.Mutex
	rounds map[highestPriorityRoundKey]*highestPriorityRoundState
}

type highestPriorityPendingMessage struct {
	key        highestPriorityRoundKey
	sourceNode int
	targetNode int
	sender     basics.Address
	digest     crypto.Digest
	tag        protocol.Tag
	data       []byte
	altData    []byte
	relay      bool
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) Init() {
}

func (sel highestPrioritySelector) ToBeHashed() (protocol.HashID, []byte) {
	return protocol.AgreementSelector, protocol.EncodeReflect(sel)
}

func (sel highestPrioritySelector) CommitteeSize(proto config.ConsensusParams) uint64 {
	switch sel.Step {
	case propose:
		return proto.NumProposers
	case soft:
		return proto.SoftCommitteeSize
	case cert:
		return proto.CertCommitteeSize
	default:
		return proto.NextCommitteeSize
	}
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) SendMessage(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	if tag != protocol.ProposalPayloadTag {
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
		return
	}

	var payload agreement.TransmittedPayload
	if err := protocol.Decode(data, &payload); err != nil {
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
		return
	}
	if !n.isPayloadSender(sourceNode, payload) {
		if n.forwardSelectedRelay(sourceNode, targetNode, tag, data, payload) {
			return
		}
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
		return
	}

	altData, altDigest, ok := n.makeEquivocatingProposalPayload(sourceNode, data)
	if !ok {
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
		return
	}

	cred, ok := n.verifyProposalCredential(sourceNode, payload)
	if !ok {
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
		return
	}

	key := highestPriorityProposalKey(payload)
	n.shared.observeProposal(key, n.currentTick, n.decisionWindowTicks, n.delayTicks, n.proposalDeadlineTicks(sourceNode, key), highestPriorityObservedProposal{
		SourceNode:           sourceNode,
		Sender:               payload.PriorVote.R.Sender,
		BlockHeaderProposer:  payload.Block.BlockHeader.Proposer,
		Credential:           cred,
		BlockDigest:          payload.PriorVote.R.Proposal.BlockDigest,
		AlternateBlockDigest: altDigest,
	})
	n.pending = append(n.pending, highestPriorityPendingMessage{
		key:        key,
		sourceNode: sourceNode,
		targetNode: targetNode,
		sender:     payload.PriorVote.R.Sender,
		tag:        tag,
		data:       data,
		altData:    altData,
	})
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) GetDownstreamFilter() DownstreamFilter {
	return n.downstream
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) ReceiveMessage(sourceNode int, tag protocol.Tag, data []byte) {
	if tag == protocol.ProposalPayloadTag {
		n.recordLocalProposalView(data)
	}
	n.upstream.ReceiveMessage(sourceNode, tag, data)
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) SetDownstreamFilter(f DownstreamFilter) {
	n.downstream = f
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) SetUpstreamFilter(f UpstreamFilter) {
	n.upstream = f
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) CreateFilter(nodeID int, fuzzer *Fuzzer) NetworkFilter {
	if n.shared == nil {
		n.shared = &highestPriorityEquivocationSharedState{
			rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
		}
	}
	priorityMode := n.priorityMode
	if priorityMode == "" {
		priorityMode = priorityModeHighest
	}
	filter := &AdvancedPriorityProposerEquivocationDelayFilter{
		nodeID:              nodeID,
		fuzzer:              fuzzer,
		delayTicks:          n.delayTicks,
		upStreamTickDelay:   n.upStreamTickDelay,
		decisionWindowTicks: n.decisionWindowTicks,
		quorumSize:          n.quorumSize,
		targetMode:          n.targetMode,
		priorityMode:        priorityMode,
		shared:              n.shared,
	}
	filter.Init()
	return filter
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) Tick(newClockTime int) bool {
	n.currentTick = newClockTime
	n.shared.finalizeRounds(newClockTime, n.priorityMode)

	sent := false
	kept := n.pending[:0]
	for _, pending := range n.pending {
		decision, ready := n.shared.decisionFor(pending.key)
		if !ready {
			kept = append(kept, pending)
			continue
		}

		if !decision.Applicable {
			n.downstream.SendMessage(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
			sent = true
			continue
		}

		if pending.sender != decision.HighestSender {
			n.downstream.SendMessage(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
			sent = true
			continue
		}

		releaseTick := n.deadlineAwareReleaseTick(pending.sourceNode, pending.key, decision)
		n.shared.updateReleaseTick(pending.key, releaseTick)
		if newClockTime < releaseTick {
			kept = append(kept, pending)
			continue
		}

		if pending.targetNode < 0 {
			for targetNode := 0; targetNode < n.fuzzer.nodesCount; targetNode++ {
				if targetNode == pending.sourceNode {
					continue
				}
				sendOriginal, sendAlternate := n.targetAssignments(pending.sourceNode, targetNode)
				if sendOriginal {
					n.downstream.SendMessage(pending.sourceNode, targetNode, pending.tag, pending.data)
					sent = true
				}
				if sendAlternate {
					n.downstream.SendMessage(pending.sourceNode, targetNode, pending.tag, pending.altData)
					sent = true
				}
			}
			continue
		}

		sendOriginal, sendAlternate := n.targetAssignments(pending.sourceNode, pending.targetNode)
		if sendOriginal {
			n.downstream.SendMessage(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
			sent = true
		}
		if sendAlternate {
			n.downstream.SendMessage(pending.sourceNode, pending.targetNode, pending.tag, pending.altData)
			sent = true
		}
	}
	n.pending = kept

	return n.upstream.Tick(newClockTime) || sent
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) deadlineAwareReleaseTick(sourceNode int, key highestPriorityRoundKey, decision highestPriorityRoundState) int {
	releaseTick := decision.ReleaseTick
	if n.fuzzer == nil || sourceNode < 0 || sourceNode >= len(n.fuzzer.ledgers) {
		return releaseTick
	}

	version, err := n.fuzzer.ledgers[sourceNode].ConsensusVersion(key.Round)
	if err != nil {
		return releaseTick
	}

	deadlineDuration := proposalFreezeTimeoutForPeriod(key.Period, version)
	deadlineTicks := durationToTicks(deadlineDuration, n.fuzzer.tickGranularity)
	targetArrivalTick := decision.FirstSeenTick + deadlineTicks - n.delayTicks - 1
	releaseTick = targetArrivalTick - n.upStreamTickDelay

	if releaseTick < decision.DecisionTick {
		releaseTick = decision.DecisionTick
	}
	if releaseTick < decision.FirstSeenTick {
		releaseTick = decision.FirstSeenTick
	}
	return releaseTick
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) deadlineAwareTargetArrivalTick(sourceNode int, key highestPriorityRoundKey, decision highestPriorityRoundState) int {
	return n.deadlineAwareReleaseTick(sourceNode, key, decision) + n.upStreamTickDelay
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) proposalDeadlineTicks(sourceNode int, key highestPriorityRoundKey) int {
	if n.fuzzer == nil || sourceNode < 0 || sourceNode >= len(n.fuzzer.ledgers) {
		return 0
	}
	version, err := n.fuzzer.ledgers[sourceNode].ConsensusVersion(key.Round)
	if err != nil {
		return 0
	}
	return durationToTicks(proposalFreezeTimeoutForPeriod(key.Period, version), n.fuzzer.tickGranularity)
}

func durationToTicks(d, granularity time.Duration) int {
	if granularity <= 0 {
		return 0
	}
	return int((d + granularity - 1) / granularity)
}

func proposalFreezeTimeoutForPeriod(periodNum uint64, version protocol.ConsensusVersion) time.Duration {
	if periodNum == 0 {
		return config.Consensus[version].AgreementFilterTimeoutPeriod0
	}
	return config.Consensus[version].AgreementFilterTimeout
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) Unmarshal(b []byte) NetworkFilterFactory {
	var jsonConfig advancedPriorityProposerEquivocationDelayFilterJSON
	if err := json.Unmarshal(b, &jsonConfig); err != nil {
		return nil
	}
	if jsonConfig.Name != "AdvancedPriorityProposerEquivocationDelayFilter" {
		return nil
	}
	if jsonConfig.DelayTicks < 0 || jsonConfig.UpStreamTickDelay < 0 || jsonConfig.DecisionWindowTicks < 0 || jsonConfig.QuorumSize < 0 {
		return nil
	}

	targetMode := jsonConfig.TargetMode
	if targetMode == "" {
		targetMode = highestPriorityTargetHalf
	}
	if targetMode != highestPriorityTargetHalf && targetMode != highestPriorityTargetQuorum {
		return nil
	}

	priorityMode := jsonConfig.PriorityMode
	if priorityMode == "" {
		priorityMode = priorityModeHighest
	}
	if priorityMode != priorityModeHighest && priorityMode != priorityModeLowest {
		return nil
	}

	return &AdvancedPriorityProposerEquivocationDelayFilter{
		delayTicks:          jsonConfig.DelayTicks,
		upStreamTickDelay:   jsonConfig.UpStreamTickDelay,
		decisionWindowTicks: jsonConfig.DecisionWindowTicks,
		quorumSize:          jsonConfig.QuorumSize,
		targetMode:          targetMode,
		priorityMode:        priorityMode,
	}
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) isPayloadSender(sourceNode int, payload agreement.TransmittedPayload) bool {
	if n.fuzzer == nil || sourceNode < 0 || sourceNode >= len(n.fuzzer.accounts) {
		return false
	}
	return n.fuzzer.accounts[sourceNode].Parent == payload.PriorVote.R.Sender
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) recordLocalProposalView(data []byte) {
	var payload agreement.TransmittedPayload
	if err := protocol.Decode(data, &payload); err != nil {
		return
	}
	key := highestPriorityProposalKey(payload)
	cred, ok := n.verifyProposalCredential(n.nodeID, payload)
	if !ok {
		return
	}
	n.shared.observeLocalProposal(key, highestPriorityLocalProposalView{
		Node:           n.nodeID,
		Tick:           n.currentTick,
		Sender:         payload.PriorVote.R.Sender,
		Credential:     cred,
		ProposalDigest: payload.PriorVote.R.Proposal.BlockDigest,
	})
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) makeEquivocatingProposalPayload(sourceNode int, data []byte) ([]byte, crypto.Digest, bool) {
	var payload agreement.TransmittedPayload
	if err := protocol.Decode(data, &payload); err != nil {
		return nil, crypto.Digest{}, false
	}

	altPayload := payload
	altPayload.Block.BlockHeader.TimeStamp++

	uv := altPayload.PriorVote
	uv.R.Proposal.BlockDigest = altPayload.Block.Digest()
	uv.R.Proposal.EncodingDigest = equivocationProposalEncodingDigest(altPayload)

	account := n.fuzzer.accounts[sourceNode]
	proto, err := n.fuzzer.ledgers[sourceNode].ConsensusParams(uv.R.Round)
	if err != nil {
		return nil, crypto.Digest{}, false
	}
	keyDilution := account.KeyDilution
	if keyDilution == 0 {
		keyDilution = proto.DefaultKeyDilution
	}

	uv.Sig = account.VotingSecrets().Sign(basics.OneTimeIDForRound(uv.R.Round, keyDilution), uv.R)
	if uv.Sig == (crypto.OneTimeSignature{}) {
		return nil, crypto.Digest{}, false
	}

	altPayload.PriorVote = uv
	return protocol.Encode(&altPayload), uv.R.Proposal.BlockDigest, true
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) forwardSelectedRelay(sourceNode, targetNode int, tag protocol.Tag, data []byte, payload agreement.TransmittedPayload) bool {
	if n.shared == nil || n.fuzzer == nil {
		return false
	}
	key := highestPriorityProposalKey(payload)
	decision, branch, ok := n.shared.branchForSelectedProposal(key, payload.PriorVote.R.Sender, payload.PriorVote.R.Proposal.BlockDigest)
	if !ok {
		return false
	}
	return n.forwardSelectedBranch(sourceNode, targetNode, decision.HighestSource, branch, tag, data)
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) forwardSelectedBranch(sourceNode, targetNode, selectedSource int, branch string, tag protocol.Tag, data []byte) bool {
	if targetNode < 0 {
		for peer := 0; peer < n.fuzzer.nodesCount; peer++ {
			if peer == sourceNode {
				continue
			}
			if n.branchAssignedToTarget(selectedSource, peer, branch) {
				n.downstream.SendMessage(sourceNode, peer, tag, data)
			}
		}
		return true
	}

	if n.branchAssignedToTarget(selectedSource, targetNode, branch) {
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
	}
	return true
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) branchAssignedToTarget(selectedSource, targetNode int, branch string) bool {
	sendOriginal, sendAlternate := n.targetAssignments(selectedSource, targetNode)
	switch branch {
	case priorityBranchOriginal:
		return sendOriginal
	case priorityBranchAlternate:
		return sendAlternate
	default:
		return false
	}
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) verifyProposalCredential(sourceNode int, payload agreement.TransmittedPayload) (committee.Credential, bool) {
	vote := payload.PriorVote
	rv := vote.R

	ledger := n.fuzzer.ledgers[sourceNode]
	proto, err := ledger.ConsensusParams(agreement.ParamsRound(rv.Round))
	if err != nil {
		return committee.Credential{}, false
	}

	balanceRound := agreement.BalanceRound(rv.Round, proto)
	record, err := ledger.LookupAgreement(balanceRound, rv.Sender)
	if err != nil {
		return committee.Credential{}, false
	}

	total, err := ledger.Circulation(balanceRound, rv.Round)
	if err != nil {
		return committee.Credential{}, false
	}

	seedRound := rv.Round.SubSaturate(basics.Round(proto.SeedLookback))
	seed, err := ledger.Seed(seedRound)
	if err != nil {
		return committee.Credential{}, false
	}

	membership := committee.Membership{
		Record: committee.BalanceRecord{
			OnlineAccountData: record,
			Addr:              rv.Sender,
		},
		Selector: highestPrioritySelector{
			Seed:   seed,
			Round:  rv.Round,
			Period: period(rv.Period),
			Step:   step(rv.Step),
		},
		TotalMoney: total,
	}

	cred, err := vote.Cred.Verify(proto, membership)
	if err != nil {
		return committee.Credential{}, false
	}
	return cred, true
}

func highestPriorityProposalKey(payload agreement.TransmittedPayload) highestPriorityRoundKey {
	return highestPriorityRoundKey{
		Round:  payload.Block.BlockHeader.Round,
		Period: uint64(payload.OriginalPeriod),
	}
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) targetAssignments(sourceNode, targetNode int) (sendOriginal, sendAlternate bool) {
	if n.targetMode == highestPriorityTargetQuorum {
		return n.quorumTargetAssignmentsForSource(sourceNode, targetNode)
	}
	if targetNode < 0 || targetNode >= n.fuzzer.nodesCount || targetNode == sourceNode {
		return false, false
	}
	sendOriginal = targetNode < n.fuzzer.nodesCount/2
	sendAlternate = !sendOriginal
	return sendOriginal, sendAlternate
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) quorumTargetAssignmentsForSource(sourceNode, targetNode int) (sendOriginal, sendAlternate bool) {
	peerOrder := n.peerOrderIndex(sourceNode, targetNode)
	if peerOrder < 0 {
		return false, false
	}

	peerCount := n.fuzzer.nodesCount - 1
	quorumSize := n.quorumRecipientCount(peerCount)
	if quorumSize == 0 {
		return false, false
	}

	sendOriginal = peerOrder < quorumSize
	sendAlternate = peerOrder >= peerCount-quorumSize
	return sendOriginal, sendAlternate
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) peerOrderIndex(sourceNode, targetNode int) int {
	if targetNode < 0 || targetNode >= n.fuzzer.nodesCount || targetNode == sourceNode {
		return -1
	}
	if sourceNode < 0 {
		return targetNode
	}
	peerOrder := targetNode
	if targetNode > sourceNode {
		peerOrder--
	}
	return peerOrder
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) quorumRecipientCount(peerCount int) int {
	if peerCount <= 0 {
		return 0
	}
	if n.quorumSize > 0 {
		if n.quorumSize > peerCount {
			return peerCount
		}
		return n.quorumSize
	}

	quorumSize := advancedPriorityThresholdRecipientCount(n.fuzzer.nodesCount)
	if quorumSize > peerCount {
		return peerCount
	}
	return quorumSize
}

func (n *AdvancedPriorityProposerEquivocationDelayFilter) Snapshot() highestPriorityInspectorSnapshot {
	snapshot := highestPriorityInspectorSnapshot{
		Enabled:             true,
		TargetMode:          n.targetMode,
		PriorityMode:        n.priorityMode,
		DelayTicks:          n.delayTicks,
		UpStreamTickDelay:   n.upStreamTickDelay,
		DecisionWindowTicks: n.decisionWindowTicks,
		QuorumSize:          n.quorumSize,
	}
	if n.shared == nil {
		return snapshot
	}
	return n.shared.snapshot(snapshot)
}

func (s *highestPriorityEquivocationSharedState) observeProposal(key highestPriorityRoundKey, currentTick, decisionWindowTicks, delayTicks, proposalDeadlineTicks int, proposal highestPriorityObservedProposal) {
	s.Lock()
	defer s.Unlock()

	state, ok := s.rounds[key]
	if !ok {
		state = &highestPriorityRoundState{
			FirstSeenTick:        currentTick,
			DecisionTick:         currentTick + decisionWindowTicks,
			ReleaseTick:          currentTick + delayTicks,
			ProposalDeadlineTick: currentTick + proposalDeadlineTicks,
			HighestSource:        -1,
			Observed:             make(map[basics.Address]highestPriorityObservedProposal),
			LocalViews:           make(map[int]map[basics.Address]highestPriorityLocalProposalView),
		}
		s.rounds[key] = state
	}
	if state.ProposalDeadlineTick == 0 && proposalDeadlineTicks > 0 {
		state.ProposalDeadlineTick = state.FirstSeenTick + proposalDeadlineTicks
	}
	if state.Decided {
		return
	}
	if _, exists := state.Observed[proposal.Sender]; exists {
		return
	}
	state.Observed[proposal.Sender] = proposal
}

func (s *highestPriorityEquivocationSharedState) observeLocalProposal(key highestPriorityRoundKey, view highestPriorityLocalProposalView) {
	s.Lock()
	defer s.Unlock()

	state, ok := s.rounds[key]
	if !ok {
		return
	}
	if state.ProposalDeadlineTick > 0 && view.Tick > state.ProposalDeadlineTick {
		return
	}
	if state.LocalViews == nil {
		state.LocalViews = make(map[int]map[basics.Address]highestPriorityLocalProposalView)
	}
	if state.LocalViews[view.Node] == nil {
		state.LocalViews[view.Node] = make(map[basics.Address]highestPriorityLocalProposalView)
	}
	if _, exists := state.LocalViews[view.Node][view.Sender]; !exists {
		state.LocalViews[view.Node][view.Sender] = view
	}
}

func (s *highestPriorityEquivocationSharedState) finalizeRounds(currentTick int, priorityMode string) {
	s.Lock()
	defer s.Unlock()

	for _, state := range s.rounds {
		if state.Decided || currentTick < state.DecisionTick {
			continue
		}
		state.Decided = true
		if len(state.Observed) < 2 {
			state.Applicable = false
			continue
		}
		if state.ReleaseTick < state.FirstSeenTick {
			state.ReleaseTick = state.FirstSeenTick
		}

		first := true
		var best highestPriorityObservedProposal
		for _, observed := range state.Observed {
			shouldReplace := false
			if first {
				shouldReplace = true
			} else if priorityMode == priorityModeLowest {
				shouldReplace = best.Credential.Less(observed.Credential)
			} else {
				shouldReplace = observed.Credential.Less(best.Credential)
			}
			if !shouldReplace && observed.Credential.Equals(best.Credential) && observed.SourceNode < best.SourceNode {
				shouldReplace = true
			}
			if shouldReplace {
				best = observed
				first = false
			}
		}
		state.Applicable = true
		state.HighestSource = best.SourceNode
		state.HighestSender = best.Sender
	}
}

func (s *highestPriorityEquivocationSharedState) decisionFor(key highestPriorityRoundKey) (highestPriorityRoundState, bool) {
	s.Lock()
	defer s.Unlock()

	state, ok := s.rounds[key]
	if !ok || !state.Decided {
		return highestPriorityRoundState{}, false
	}
	return *state, true
}

func (s *highestPriorityEquivocationSharedState) hasRound(key highestPriorityRoundKey) bool {
	s.Lock()
	defer s.Unlock()

	_, ok := s.rounds[key]
	return ok
}

func (s *highestPriorityEquivocationSharedState) branchForSelectedProposal(key highestPriorityRoundKey, sender basics.Address, digest crypto.Digest) (highestPriorityRoundState, string, bool) {
	s.Lock()
	defer s.Unlock()

	state, ok := s.rounds[key]
	if !ok || !state.Decided || !state.Applicable || sender != state.HighestSender {
		return highestPriorityRoundState{}, "", false
	}
	observed, ok := state.Observed[sender]
	if !ok {
		return highestPriorityRoundState{}, "", false
	}
	if observed.BlockDigest == digest {
		return *state, priorityBranchOriginal, true
	}
	if observed.AlternateBlockDigest == digest {
		return *state, priorityBranchAlternate, true
	}
	return highestPriorityRoundState{}, "", false
}

func (s *highestPriorityEquivocationSharedState) branchForAnyProposal(key highestPriorityRoundKey, sender basics.Address, digest crypto.Digest) (highestPriorityRoundState, int, string, bool) {
	s.Lock()
	defer s.Unlock()

	state, ok := s.rounds[key]
	if !ok {
		return highestPriorityRoundState{}, -1, "", false
	}
	observed, ok := state.Observed[sender]
	if !ok {
		return highestPriorityRoundState{}, -1, "", false
	}
	if observed.BlockDigest == digest {
		return *state, observed.SourceNode, priorityBranchOriginal, true
	}
	if observed.AlternateBlockDigest == digest {
		return *state, observed.SourceNode, priorityBranchAlternate, true
	}
	return highestPriorityRoundState{}, -1, "", false
}

func (s *highestPriorityEquivocationSharedState) updateReleaseTick(key highestPriorityRoundKey, releaseTick int) {
	s.Lock()
	defer s.Unlock()

	state, ok := s.rounds[key]
	if !ok {
		return
	}
	state.ReleaseTick = releaseTick
}

func (s *highestPriorityEquivocationSharedState) snapshot(base highestPriorityInspectorSnapshot) highestPriorityInspectorSnapshot {
	s.Lock()
	defer s.Unlock()

	keys := make([]highestPriorityRoundKey, 0, len(s.rounds))
	for key := range s.rounds {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Round == keys[j].Round {
			return keys[i].Period < keys[j].Period
		}
		return keys[i].Round < keys[j].Round
	})

	base.ObservedRounds = len(keys)
	base.Rounds = make([]highestPriorityInspectorRound, 0, len(keys))
	for _, key := range keys {
		state := s.rounds[key]
		round := highestPriorityInspectorRound{
			Round:                uint64(key.Round),
			Period:               key.Period,
			FirstSeenTick:        state.FirstSeenTick,
			DecisionTick:         state.DecisionTick,
			ReleaseTick:          state.ReleaseTick,
			ProposalDeadlineTick: state.ProposalDeadlineTick,
			Applicable:           state.Applicable,
			HighestSource:        state.HighestSource,
			ProposerCount:        len(state.Observed),
			Proposers:            make([]highestPriorityInspectorRoundProposer, 0, len(state.Observed)),
			SoftVoteTargets:      make([]highestPriorityInspectorSoftVoteTarget, 0, len(state.LocalViews)),
		}
		if state.Applicable {
			base.ApplicableRounds++
		}

		proposers := make([]highestPriorityObservedProposal, 0, len(state.Observed))
		for _, observed := range state.Observed {
			proposers = append(proposers, observed)
		}
		priorityRanks := priorityRanksHighToLow(proposers)
		sort.Slice(proposers, func(i, j int) bool {
			if proposers[i].SourceNode == proposers[j].SourceNode {
				return proposers[i].Sender.String() < proposers[j].Sender.String()
			}
			return proposers[i].SourceNode < proposers[j].SourceNode
		})
		for _, observed := range proposers {
			isHighest := state.Applicable && observed.Sender == state.HighestSender
			if isHighest {
				round.HighestSender = observed.Sender.String()
			}
			round.Proposers = append(round.Proposers, highestPriorityInspectorRoundProposer{
				SourceNode:           observed.SourceNode,
				Sender:               observed.Sender.String(),
				BlockHeaderProposer:  observed.BlockHeaderProposer.String(),
				LowestOutputDigest:   observed.Credential.LowestOutputDigest().String(),
				BlockDigest:          observed.BlockDigest.String(),
				AlternateBlockDigest: observed.AlternateBlockDigest.String(),
				PriorityRank:         priorityRanks[observed.Sender],
				IsHighest:            isHighest,
			})
		}
		softVoteNodes := make([]int, 0, len(state.LocalViews))
		for node := range state.LocalViews {
			softVoteNodes = append(softVoteNodes, node)
		}
		sort.Ints(softVoteNodes)
		for _, node := range softVoteNodes {
			target, ok := highestPriorityLocalTargetAtOrBefore(state.LocalViews[node], state.ProposalDeadlineTick)
			if !ok {
				continue
			}
			source, branch, matched := softVoteTargetSource(state, target.ProposalDigest)
			round.SoftVoteTargets = append(round.SoftVoteTargets, highestPriorityInspectorSoftVoteTarget{
				Node:           target.Node,
				Tick:           target.Tick,
				VoteSender:     target.Sender.String(),
				ProposalDigest: target.ProposalDigest.String(),
				ProposalSource: source,
				ProposalBranch: branch,
				Matched:        matched,
			})
		}

		base.Rounds = append(base.Rounds, round)
	}
	return base
}

func highestPriorityLocalTarget(views map[basics.Address]highestPriorityLocalProposalView) (highestPriorityLocalProposalView, bool) {
	return highestPriorityLocalTargetAtOrBefore(views, 0)
}

func highestPriorityLocalTargetAtOrBefore(views map[basics.Address]highestPriorityLocalProposalView, deadlineTick int) (highestPriorityLocalProposalView, bool) {
	first := true
	var best highestPriorityLocalProposalView
	for _, view := range views {
		if deadlineTick > 0 && view.Tick > deadlineTick {
			continue
		}
		replace := false
		if first {
			replace = true
		} else if view.Credential.Less(best.Credential) {
			replace = true
		} else if view.Credential.Equals(best.Credential) && view.Sender.String() < best.Sender.String() {
			replace = true
		}
		if replace {
			best = view
			first = false
		}
	}
	return best, !first
}

func softVoteTargetSource(state *highestPriorityRoundState, digest crypto.Digest) (int, string, bool) {
	for _, observed := range state.Observed {
		if observed.BlockDigest == digest {
			return observed.SourceNode, priorityBranchOriginal, true
		}
		if observed.AlternateBlockDigest == digest {
			return observed.SourceNode, priorityBranchAlternate, true
		}
	}
	return -1, "", false
}

func priorityRanksHighToLow(proposers []highestPriorityObservedProposal) map[basics.Address]int {
	ranked := append([]highestPriorityObservedProposal(nil), proposers...)
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Credential.Equals(ranked[j].Credential) {
			if ranked[i].SourceNode == ranked[j].SourceNode {
				return ranked[i].Sender.String() < ranked[j].Sender.String()
			}
			return ranked[i].SourceNode < ranked[j].SourceNode
		}
		return ranked[i].Credential.Less(ranked[j].Credential)
	})

	ranks := make(map[basics.Address]int, len(ranked))
	for i, proposer := range ranked {
		ranks[proposer.Sender] = i + 1
	}
	return ranks
}

func TestAdvancedPriorityFilterUnmarshalHighestMode(t *testing.T) {
	filterJSON := []byte(`{
		"Name":"AdvancedPriorityProposerEquivocationDelayFilter",
		"DelayTicks":0,
		"UpStreamTickDelay":58,
		"DecisionWindowTicks":2,
		"TargetMode":"half",
		"PriorityMode":"highest"
	}`)

	filterFactory := (&AdvancedPriorityProposerEquivocationDelayFilter{}).Unmarshal(filterJSON)
	require.NotNil(t, filterFactory)

	filter, ok := filterFactory.(*AdvancedPriorityProposerEquivocationDelayFilter)
	require.True(t, ok)
	require.Equal(t, priorityModeHighest, filter.priorityMode)
}

func TestAdvancedPriorityFilterUnmarshalLowestMode(t *testing.T) {
	filterJSON := []byte(`{
		"Name":"AdvancedPriorityProposerEquivocationDelayFilter",
		"DelayTicks":0,
		"UpStreamTickDelay":58,
		"DecisionWindowTicks":2,
		"TargetMode":"half",
		"PriorityMode":"lowest"
	}`)

	filterFactory := (&AdvancedPriorityProposerEquivocationDelayFilter{}).Unmarshal(filterJSON)
	require.NotNil(t, filterFactory)

	filter, ok := filterFactory.(*AdvancedPriorityProposerEquivocationDelayFilter)
	require.True(t, ok)
	require.Equal(t, priorityModeLowest, filter.priorityMode)
}

func TestAdvancedPriorityFilterCreateFilterPreservesMode(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationDelayFilter{
		targetMode:          highestPriorityTargetHalf,
		decisionWindowTicks: 2,
		upStreamTickDelay:   58,
		priorityMode:        priorityModeLowest,
	}

	created := filter.CreateFilter(0, &Fuzzer{nodesCount: 2})
	targeted, ok := created.(*AdvancedPriorityProposerEquivocationDelayFilter)
	require.True(t, ok)
	require.Equal(t, priorityModeLowest, targeted.priorityMode)
	require.Equal(t, priorityModeLowest, targeted.Snapshot().PriorityMode)
}

func TestAdvancedPriorityFilterQuorumTargetsPeerQuorums(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationDelayFilter{
		fuzzer:     &Fuzzer{nodesCount: 10},
		targetMode: highestPriorityTargetQuorum,
		quorumSize: 7,
	}

	originalCount := 0
	alternateCount := 0
	overlapCount := 0
	for targetNode := 0; targetNode < filter.fuzzer.nodesCount; targetNode++ {
		sendOriginal, sendAlternate := filter.targetAssignments(0, targetNode)
		if sendOriginal {
			originalCount++
		}
		if sendAlternate {
			alternateCount++
		}
		if sendOriginal && sendAlternate {
			overlapCount++
		}
	}

	require.Equal(t, 7, originalCount)
	require.Equal(t, 7, alternateCount)
	require.Equal(t, 5, overlapCount)
}

func TestDurationToTicks(t *testing.T) {
	require.Equal(t, 57, durationToTicks(17*time.Second, 300*time.Millisecond))
	require.Equal(t, 1, durationToTicks(1*time.Millisecond, 300*time.Millisecond))
}

func TestProposalFreezeTimeoutForPeriodUsesFilterTimeout(t *testing.T) {
	version := protocol.ConsensusCurrentVersion

	require.Equal(t, config.Consensus[version].AgreementFilterTimeoutPeriod0, proposalFreezeTimeoutForPeriod(0, version))
	require.Equal(t, config.Consensus[version].AgreementFilterTimeout, proposalFreezeTimeoutForPeriod(1, version))
}

func TestAdvancedPriorityFilterFinalizeRoundsSelectsLowestMode(t *testing.T) {
	shared := &highestPriorityEquivocationSharedState{
		rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
	}
	key := highestPriorityRoundKey{Round: 3, Period: 0}
	senderA := basics.Address{1}
	senderB := basics.Address{2}
	credA := committee.Credential{Weight: 1, VrfOut: crypto.Digest{1}, DomainSeparationEnabled: false}
	credB := committee.Credential{Weight: 1, VrfOut: crypto.Digest{2}, DomainSeparationEnabled: false}

	shared.observeProposal(key, 10, 2, 0, 10, highestPriorityObservedProposal{
		SourceNode: 0,
		Sender:     senderA,
		Credential: credA,
	})
	shared.observeProposal(key, 10, 2, 0, 10, highestPriorityObservedProposal{
		SourceNode: 1,
		Sender:     senderB,
		Credential: credB,
	})

	shared.finalizeRounds(12, priorityModeLowest)
	state, ok := shared.decisionFor(key)
	require.True(t, ok)
	require.True(t, state.Applicable)

	expected := senderA
	if credA.Less(credB) {
		expected = senderB
	}
	require.Equal(t, expected, state.HighestSender)
}

func TestAdvancedPriorityDeadlineAwareReleaseTickAccountsForGlobalOverhead(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationFilter{
		deadlineAware:           true,
		globalCommOverheadTicks: 5,
	}
	state := highestPriorityRoundState{
		FirstSeenTick:        100,
		DecisionTick:         120,
		ProposalDeadlineTick: 150,
	}

	releaseTick := filter.deadlineAwareReleaseTickForState(state, 50, true)

	require.Equal(t, 139, releaseTick)
	require.Equal(t, state.ProposalDeadlineTick-1, releaseTick+filter.deadlineAwareSchedulingOverheadTicks())
}

func TestAdvancedPriorityDeadlineAwareReleaseTickDoesNotLeaveRelayTime(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationFilter{
		deadlineAware:           true,
		globalCommOverheadTicks: 1,
	}
	state := highestPriorityRoundState{
		FirstSeenTick:        0,
		DecisionTick:         2,
		ProposalDeadlineTick: 10,
	}

	releaseTick := filter.deadlineAwareReleaseTickForState(state, 10, true)

	require.Equal(t, 7, releaseTick)
	require.Equal(t, state.ProposalDeadlineTick-1, releaseTick+filter.communicationOverheadTicks())
	require.Greater(t, releaseTick+2*filter.communicationOverheadTicks(), state.ProposalDeadlineTick)
}

func TestAdvancedPriorityDeadlineAwareReleaseTickClampsToDecisionAndFirstSeen(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationFilter{
		deadlineAware:           true,
		globalCommOverheadTicks: 10,
	}
	state := highestPriorityRoundState{
		FirstSeenTick: 100,
		DecisionTick:  130,
	}

	require.Equal(t, 130, filter.deadlineAwareReleaseTickForState(state, 20, true))
	require.Equal(t, 100, filter.deadlineAwareReleaseTickForState(state, 10, false))
}

type advancedPriorityRecordingDownstream struct {
	messages []AlgoMessage
}

func (r *advancedPriorityRecordingDownstream) SendMessage(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	r.messages = append(r.messages, AlgoMessage{
		sourceNode: sourceNode,
		targetNode: targetNode,
		tag:        tag,
		data:       data,
	})
}

func (r *advancedPriorityRecordingDownstream) GetDownstreamFilter() DownstreamFilter {
	return nil
}

type advancedPriorityRecordingUpstream struct {
	messages []AlgoMessage
}

func (r *advancedPriorityRecordingUpstream) ReceiveMessage(sourceNode int, tag protocol.Tag, data []byte) {
	r.messages = append(r.messages, AlgoMessage{
		sourceNode: sourceNode,
		tag:        tag,
		data:       data,
	})
}

func (r *advancedPriorityRecordingUpstream) Tick(int) bool {
	return false
}

func TestAdvancedPriorityGlobalOverheadDelaysGenericDownstreamAndUpstreamMessages(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationFilter{
		globalCommOverheadTicks: 3,
		shared: &highestPriorityEquivocationSharedState{
			rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
		},
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	upstream := &advancedPriorityRecordingUpstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(upstream)

	filter.SendMessage(1, 2, protocol.Tag("xx"), []byte("downstream"))
	filter.ReceiveMessage(1, protocol.Tag("yy"), []byte("upstream"))

	require.Empty(t, downstream.messages)
	require.Empty(t, upstream.messages)
	require.False(t, filter.Tick(2))
	require.Empty(t, downstream.messages)
	require.Empty(t, upstream.messages)
	require.True(t, filter.Tick(3))
	require.Len(t, downstream.messages, 1)
	require.Len(t, upstream.messages, 1)
	require.Equal(t, protocol.Tag("xx"), downstream.messages[0].tag)
	require.Equal(t, protocol.Tag("yy"), upstream.messages[0].tag)
}

func TestAdvancedPriorityBenignModeAppliesGlobalOverheadWithoutHoldingProposals(t *testing.T) {
	filter := &AdvancedPriorityProposerEquivocationFilter{
		attackMode:              attackModeBenign,
		globalCommOverheadTicks: 2,
		shared: &highestPriorityEquivocationSharedState{
			rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
		},
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	upstream := &advancedPriorityRecordingUpstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(upstream)

	filter.SendMessage(1, 2, protocol.ProposalPayloadTag, []byte("not-a-real-payload"))

	require.Empty(t, filter.pending)
	require.Empty(t, downstream.messages)
	require.False(t, filter.Tick(1))
	require.Empty(t, downstream.messages)
	require.True(t, filter.Tick(2))
	require.Len(t, downstream.messages, 1)
	require.Equal(t, protocol.ProposalPayloadTag, downstream.messages[0].tag)
}

func TestAdvancedPriorityPartialDeliveryImmediateAllTargetsWaitsForDecisionWindow(t *testing.T) {
	key := highestPriorityRoundKey{Round: 7, Period: 0}
	senderA := basics.Address{1}
	senderB := basics.Address{2}
	digestA := crypto.Digest{1}
	digestB := crypto.Digest{2}
	shared := &highestPriorityEquivocationSharedState{
		rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
	}
	shared.observeProposal(key, 10, 2, 0, 20, highestPriorityObservedProposal{
		SourceNode:  0,
		Sender:      senderA,
		BlockDigest: digestA,
	})
	shared.observeProposal(key, 10, 2, 0, 20, highestPriorityObservedProposal{
		SourceNode:  2,
		Sender:      senderB,
		BlockDigest: digestB,
	})

	filter := &AdvancedPriorityProposerEquivocationFilter{
		fuzzer:             &Fuzzer{nodesCount: 4},
		proposalTargetMode: proposalTargetSelectionAll,
		priorityMode:       priorityModeHighest,
		attackMode:         attackModePartialDelivery,
		targetMode:         highestPriorityTargetHalf,
		pending: []highestPriorityPendingMessage{
			{
				key:        key,
				sourceNode: 0,
				targetNode: 1,
				sender:     senderA,
				digest:     digestA,
				tag:        protocol.ProposalPayloadTag,
				data:       []byte("proposal"),
			},
		},
		shared: shared,
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	upstream := &advancedPriorityRecordingUpstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(upstream)

	require.False(t, filter.Tick(11))
	require.Empty(t, downstream.messages)
	require.Len(t, filter.pending, 1)

	require.True(t, filter.Tick(12))
	require.Len(t, downstream.messages, 1)
	require.Empty(t, filter.pending)
	require.Equal(t, protocol.ProposalPayloadTag, downstream.messages[0].tag)
	require.Equal(t, 0, downstream.messages[0].sourceNode)
	require.Equal(t, 1, downstream.messages[0].targetNode)
}

func TestAdvancedPriorityPartialDeliveryImmediateLetsPayloadRelaysPropagate(t *testing.T) {
	key := highestPriorityRoundKey{Round: 8, Period: 0}
	sender := basics.Address{1}
	digest := crypto.Digest{1}
	shared := &highestPriorityEquivocationSharedState{
		rounds: map[highestPriorityRoundKey]*highestPriorityRoundState{
			key: {
				Decided:       true,
				Applicable:    true,
				HighestSource: 0,
				HighestSender: sender,
				Observed: map[basics.Address]highestPriorityObservedProposal{
					sender: {
						SourceNode:  0,
						Sender:      sender,
						BlockDigest: digest,
					},
				},
			},
		},
	}
	filter := &AdvancedPriorityProposerEquivocationFilter{
		fuzzer:             &Fuzzer{nodesCount: 4},
		proposalTargetMode: priorityModeHighest,
		priorityMode:       priorityModeHighest,
		attackMode:         attackModePartialDelivery,
		targetMode:         highestPriorityTargetHalf,
		shared:             shared,
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(&advancedPriorityRecordingUpstream{})

	var payload agreement.TransmittedPayload
	payload.Block.BlockHeader.Round = key.Round
	payload.PriorVote.R.Sender = sender
	payload.PriorVote.R.Proposal.BlockDigest = digest

	filter.SendMessage(2, 3, protocol.ProposalPayloadTag, protocol.Encode(&payload))

	require.Len(t, downstream.messages, 1)
	require.Empty(t, filter.pending)
	require.Equal(t, 2, downstream.messages[0].sourceNode)
	require.Equal(t, 3, downstream.messages[0].targetNode)
}

func TestAdvancedPriorityRelayPayloadPassesThroughAfterDecisionWindow(t *testing.T) {
	key := highestPriorityRoundKey{Round: 9, Period: 0}
	sender := basics.Address{1}
	digest := crypto.Digest{1}
	shared := &highestPriorityEquivocationSharedState{
		rounds: map[highestPriorityRoundKey]*highestPriorityRoundState{
			key: {
				Decided:       true,
				Applicable:    true,
				HighestSource: 0,
				HighestSender: sender,
				Observed: map[basics.Address]highestPriorityObservedProposal{
					sender: {
						SourceNode:  0,
						Sender:      sender,
						BlockDigest: digest,
					},
				},
			},
		},
	}
	filter := &AdvancedPriorityProposerEquivocationFilter{
		fuzzer:             &Fuzzer{nodesCount: 4},
		proposalTargetMode: priorityModeHighest,
		priorityMode:       priorityModeHighest,
		attackMode:         attackModeEquivocate,
		deadlineAware:      true,
		targetMode:         highestPriorityTargetHalf,
		shared:             shared,
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(&advancedPriorityRecordingUpstream{})

	var payload agreement.TransmittedPayload
	payload.Block.BlockHeader.Round = key.Round
	payload.PriorVote.R.Sender = sender
	payload.PriorVote.R.Proposal.BlockDigest = digest

	filter.SendMessage(2, 3, protocol.ProposalPayloadTag, protocol.Encode(&payload))

	require.Len(t, downstream.messages, 1)
	require.Empty(t, filter.pending)
	require.Equal(t, 2, downstream.messages[0].sourceNode)
	require.Equal(t, 3, downstream.messages[0].targetNode)
}

func TestAdvancedPriorityDeferredRelayPayloadReleasesNormallyAtDecisionWindow(t *testing.T) {
	key := highestPriorityRoundKey{Round: 10, Period: 0}
	sender := basics.Address{1}
	digest := crypto.Digest{1}
	shared := &highestPriorityEquivocationSharedState{
		rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
	}
	shared.observeProposal(key, 10, 2, 0, 20, highestPriorityObservedProposal{
		SourceNode:  0,
		Sender:      sender,
		BlockDigest: digest,
	})
	filter := &AdvancedPriorityProposerEquivocationFilter{
		fuzzer:             &Fuzzer{nodesCount: 4},
		proposalTargetMode: priorityModeHighest,
		priorityMode:       priorityModeHighest,
		attackMode:         attackModeEquivocate,
		deadlineAware:      true,
		targetMode:         highestPriorityTargetHalf,
		shared:             shared,
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(&advancedPriorityRecordingUpstream{})

	var payload agreement.TransmittedPayload
	payload.Block.BlockHeader.Round = key.Round
	payload.PriorVote.R.Sender = sender
	payload.PriorVote.R.Proposal.BlockDigest = digest

	filter.SendMessage(2, 3, protocol.ProposalPayloadTag, protocol.Encode(&payload))
	require.Len(t, filter.pending, 1)
	require.True(t, filter.pending[0].relay)

	require.False(t, filter.Tick(11))
	require.Empty(t, downstream.messages)
	require.Len(t, filter.pending, 1)

	require.True(t, filter.Tick(12))
	require.Len(t, downstream.messages, 1)
	require.Empty(t, filter.pending)
	require.Equal(t, 2, downstream.messages[0].sourceNode)
	require.Equal(t, 3, downstream.messages[0].targetNode)
}

func TestAdvancedPriorityPartialDeliveryImmediateLetsProposalVoteRelaysPropagate(t *testing.T) {
	key := highestPriorityRoundKey{Round: 11, Period: 0}
	sender := basics.Address{1}
	digest := crypto.Digest{1}
	filter := &AdvancedPriorityProposerEquivocationFilter{
		fuzzer:             &Fuzzer{nodesCount: 4},
		proposalTargetMode: priorityModeHighest,
		priorityMode:       priorityModeHighest,
		attackMode:         attackModePartialDelivery,
		targetMode:         highestPriorityTargetHalf,
		shared: &highestPriorityEquivocationSharedState{
			rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
		},
	}
	filter.Init()
	downstream := &advancedPriorityRecordingDownstream{}
	filter.SetDownstreamFilter(downstream)
	filter.SetUpstreamFilter(&advancedPriorityRecordingUpstream{})

	uv := unauthenticatedVote{}
	uv.R.Sender = sender
	uv.R.Round = key.Round
	uv.R.Period = period(key.Period)
	uv.R.Step = propose
	uv.R.Proposal.EntryDigest = digest

	filter.SendMessage(2, 3, protocol.AgreementVoteTag, protocol.EncodeReflect(&uv))

	require.Len(t, downstream.messages, 1)
	require.Empty(t, filter.pending)
	require.Equal(t, protocol.AgreementVoteTag, downstream.messages[0].tag)
	require.Equal(t, 2, downstream.messages[0].sourceNode)
	require.Equal(t, 3, downstream.messages[0].targetNode)
}

func TestAdvancedPriorityLowestJSONUsesAdvancedFilter(t *testing.T) {
	jsonPath := filepath.Join("testdata", "lowest_priority_proposer_equivocation_delayed_split_test.json")
	jsonBytes, err := os.ReadFile(jsonPath)
	require.NoError(t, err)

	var fuzzerTest FuzzerTestFile
	err = json.Unmarshal(jsonBytes, &fuzzerTest)
	require.NoError(t, err)
	require.NotEmpty(t, fuzzerTest.Filters)

	filterConfig, err := json.Marshal(fuzzerTest.Filters[0])
	require.NoError(t, err)

	var filterFactory NetworkFilterFactory
	for _, regFactory := range registeredFilterFactories {
		filterFactory = regFactory.Unmarshal(filterConfig)
		if filterFactory != nil {
			break
		}
	}

	require.NotNil(t, filterFactory)
	filter, ok := filterFactory.(*AdvancedPriorityProposerEquivocationFilter)
	require.True(t, ok)
	require.Equal(t, priorityModeLowest, filter.proposalTargetMode)
	require.True(t, filter.deadlineAware)
}

func TestAdvancedPrioritySoftTargetsDeduplicateSameSender(t *testing.T) {
	shared := &highestPriorityEquivocationSharedState{
		rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
	}
	key := highestPriorityRoundKey{Round: 7, Period: 0}
	sender := basics.Address{1}
	originalDigest := crypto.Digest{1}
	alternateDigest := crypto.Digest{2}
	cred := committee.Credential{Weight: 1, VrfOut: crypto.Digest{3}}

	shared.observeProposal(key, 0, 2, 0, 100, highestPriorityObservedProposal{
		SourceNode:           4,
		Sender:               sender,
		Credential:           cred,
		BlockDigest:          originalDigest,
		AlternateBlockDigest: alternateDigest,
	})
	shared.observeLocalProposal(key, highestPriorityLocalProposalView{
		Node:           0,
		Tick:           10,
		Sender:         sender,
		Credential:     cred,
		ProposalDigest: originalDigest,
	})
	shared.observeLocalProposal(key, highestPriorityLocalProposalView{
		Node:           0,
		Tick:           11,
		Sender:         sender,
		Credential:     cred,
		ProposalDigest: alternateDigest,
	})

	snapshot := shared.snapshot(highestPriorityInspectorSnapshot{})
	require.Len(t, snapshot.Rounds, 1)
	require.Len(t, snapshot.Rounds[0].SoftVoteTargets, 1)
	require.Equal(t, originalDigest.String(), snapshot.Rounds[0].SoftVoteTargets[0].ProposalDigest)
	require.Equal(t, priorityBranchOriginal, snapshot.Rounds[0].SoftVoteTargets[0].ProposalBranch)
}

func TestAdvancedPrioritySoftTargetsIgnorePayloadsAfterFreezeDeadline(t *testing.T) {
	shared := &highestPriorityEquivocationSharedState{
		rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
	}
	key := highestPriorityRoundKey{Round: 8, Period: 0}
	earlySender := basics.Address{1}
	lateSender := basics.Address{2}
	earlyDigest := crypto.Digest{1}
	lateDigest := crypto.Digest{2}
	earlyCred := committee.Credential{Weight: 1, VrfOut: crypto.Digest{2}}
	lateCred := committee.Credential{Weight: 1, VrfOut: crypto.Digest{1}}

	shared.observeProposal(key, 0, 2, 0, 10, highestPriorityObservedProposal{
		SourceNode:  4,
		Sender:      earlySender,
		Credential:  earlyCred,
		BlockDigest: earlyDigest,
	})
	shared.observeProposal(key, 0, 2, 0, 10, highestPriorityObservedProposal{
		SourceNode:  5,
		Sender:      lateSender,
		Credential:  lateCred,
		BlockDigest: lateDigest,
	})
	shared.observeLocalProposal(key, highestPriorityLocalProposalView{
		Node:           0,
		Tick:           9,
		Sender:         earlySender,
		Credential:     earlyCred,
		ProposalDigest: earlyDigest,
	})
	shared.observeLocalProposal(key, highestPriorityLocalProposalView{
		Node:           0,
		Tick:           11,
		Sender:         lateSender,
		Credential:     lateCred,
		ProposalDigest: lateDigest,
	})

	snapshot := shared.snapshot(highestPriorityInspectorSnapshot{})
	require.Len(t, snapshot.Rounds, 1)
	require.Len(t, snapshot.Rounds[0].SoftVoteTargets, 1)
	require.Equal(t, earlyDigest.String(), snapshot.Rounds[0].SoftVoteTargets[0].ProposalDigest)
	require.Equal(t, 9, snapshot.Rounds[0].SoftVoteTargets[0].Tick)
}
