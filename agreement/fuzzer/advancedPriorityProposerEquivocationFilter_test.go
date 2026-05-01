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
	"bytes"
	"container/heap"
	"encoding/json"

	"github.com/algorand/go-deadlock"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/committee"
	"github.com/algorand/go-algorand/protocol"
)

const (
	configurableProposerEquivocationFilterName = "ConfigurableProposerEquivocationFilter"
	proposalTargetSelectionAll                 = "all"
	deliveryTargetSelectionThreshold           = "threshold"
	attackModeEquivocate                       = "equivocate"
	attackModePartialDelivery                  = "partial-delivery"
	attackModeBenign                           = "benign"
)

// AdvancedPriorityProposerEquivocationFilter is the consolidated proposer
// equivocation attack filter. It can target the highest-priority proposer, the
// lowest-priority proposer, or every proposer; it can either release immediately
// after target selection or schedule the attacked proposal near the proposal
// deadline. In equivocation mode it delivers conflicting payloads to the
// selected recipient shape; in partial-delivery mode it only delivers the
// original proposal to that recipient shape.
type AdvancedPriorityProposerEquivocationFilter struct {
	NetworkFilter
	NetworkFilterFactory

	upstream   UpstreamFilter
	downstream DownstreamFilter

	nodeID                  int
	fuzzer                  *Fuzzer
	decisionWindowTicks     int
	quorumSize              int
	targetMode              string
	priorityMode            string
	proposalTargetMode      string
	attackMode              string
	deadlineAware           bool
	globalCommOverheadTicks int

	currentTick            int
	pending                []highestPriorityPendingMessage
	altVotes               map[highestPriorityVoteKey][]byte
	shared                 *highestPriorityEquivocationSharedState
	upMutex                deadlock.Mutex
	downMutex              deadlock.Mutex
	upStreamMessageQueue   PriorityQueue
	downStreamMessageQueue PriorityQueue
}

type highestPriorityVoteKey struct {
	round  highestPriorityRoundKey
	sender basics.Address
}

type advancedPriorityProposerEquivocationFilterJSON struct {
	Name                    string
	DecisionWindowTicks     int
	QuorumSize              int
	TargetMode              string
	DeliveryTargetSelection string
	PriorityMode            string
	ProposalTargetSelection string
	AttackMode              string
	DeadlineAware           bool
	GlobalCommOverheadTicks int
}

func (n *AdvancedPriorityProposerEquivocationFilter) Init() {
	heap.Init(&n.upStreamMessageQueue)
	heap.Init(&n.downStreamMessageQueue)
}

func (n *AdvancedPriorityProposerEquivocationFilter) SendMessage(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	if n.attackMode == attackModeBenign {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}
	switch tag {
	case protocol.ProposalPayloadTag:
		n.sendProposalPayload(sourceNode, targetNode, tag, data)
	case protocol.AgreementVoteTag:
		n.sendProposalVote(sourceNode, targetNode, tag, data)
	default:
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
	}
}

func (n *AdvancedPriorityProposerEquivocationFilter) sendProposalPayload(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	var payload agreement.TransmittedPayload
	if err := protocol.Decode(data, &payload); err != nil {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}
	key := highestPriorityProposalKey(payload)
	if !n.isPayloadSender(sourceNode, payload) {
		if n.deferRelayUntilDecision(sourceNode, targetNode, tag, data, payload.PriorVote.R.Sender, payload.PriorVote.R.Proposal.BlockDigest, key) {
			return
		}
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}

	cred, ok := n.verifyProposalCredential(sourceNode, payload)
	if !ok {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}

	var altData []byte
	var altVoteData []byte
	var altDigest crypto.Digest
	if n.attackMode == attackModeEquivocate {
		altData, altVoteData, altDigest, ok = n.makeEquivocatingProposalPayload(sourceNode, data)
		if !ok {
			n.enqueueDownstream(sourceNode, targetNode, tag, data)
			return
		}
	}

	n.shared.observeProposal(key, n.currentTick, n.decisionWindowTicks, 0, n.proposalDeadlineTicks(sourceNode, key), highestPriorityObservedProposal{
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
		digest:     payload.PriorVote.R.Proposal.BlockDigest,
		tag:        tag,
		data:       data,
		altData:    altData,
	})
	if n.attackMode == attackModeEquivocate {
		n.rememberAlternateVoteData(key, payload.PriorVote.R.Sender, altVoteData)
		n.attachAlternateVoteData(key, payload.PriorVote.R.Sender, altVoteData)
	}
}

func (n *AdvancedPriorityProposerEquivocationFilter) sendProposalVote(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	var uv unauthenticatedVote
	if err := protocol.DecodeStream(bytes.NewBuffer(data), &uv); err != nil {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}
	if uv.R.Step != propose {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}
	key := highestPriorityRoundKey{
		Round:  uv.R.Round,
		Period: uint64(uv.R.Period),
	}
	if !n.isAddressSender(sourceNode, uv.R.Sender) {
		if n.deferRelayUntilDecision(sourceNode, targetNode, tag, data, uv.R.Sender, uv.R.Proposal.EntryDigest, key) {
			return
		}
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return
	}
	n.pending = append(n.pending, highestPriorityPendingMessage{
		key:        key,
		sourceNode: sourceNode,
		targetNode: targetNode,
		sender:     uv.R.Sender,
		digest:     uv.R.Proposal.EntryDigest,
		tag:        tag,
		data:       data,
		altData:    n.alternateVoteData(key, uv.R.Sender),
	})
}

func (n *AdvancedPriorityProposerEquivocationFilter) rememberAlternateVoteData(key highestPriorityRoundKey, sender basics.Address, altVoteData []byte) {
	if len(altVoteData) == 0 {
		return
	}
	if n.altVotes == nil {
		n.altVotes = make(map[highestPriorityVoteKey][]byte)
	}
	n.altVotes[highestPriorityVoteKey{round: key, sender: sender}] = altVoteData
}

func (n *AdvancedPriorityProposerEquivocationFilter) alternateVoteData(key highestPriorityRoundKey, sender basics.Address) []byte {
	if n.altVotes == nil {
		return nil
	}
	return n.altVotes[highestPriorityVoteKey{round: key, sender: sender}]
}

func (n *AdvancedPriorityProposerEquivocationFilter) attachAlternateVoteData(key highestPriorityRoundKey, sender basics.Address, altVoteData []byte) {
	if len(altVoteData) == 0 {
		return
	}
	for i := range n.pending {
		if n.pending[i].tag == protocol.AgreementVoteTag && n.pending[i].key == key && n.pending[i].sender == sender {
			n.pending[i].altData = altVoteData
		}
	}
}

func (n *AdvancedPriorityProposerEquivocationFilter) GetDownstreamFilter() DownstreamFilter {
	return n.downstream
}

func (n *AdvancedPriorityProposerEquivocationFilter) ReceiveMessage(sourceNode int, tag protocol.Tag, data []byte) {
	n.enqueueUpstream(sourceNode, tag, data)
}

func (n *AdvancedPriorityProposerEquivocationFilter) SetDownstreamFilter(f DownstreamFilter) {
	n.downstream = f
}

func (n *AdvancedPriorityProposerEquivocationFilter) SetUpstreamFilter(f UpstreamFilter) {
	n.upstream = f
}

func (n *AdvancedPriorityProposerEquivocationFilter) CreateFilter(nodeID int, fuzzer *Fuzzer) NetworkFilter {
	if n.shared == nil {
		n.shared = &highestPriorityEquivocationSharedState{
			rounds: make(map[highestPriorityRoundKey]*highestPriorityRoundState),
		}
	}
	priorityMode := n.priorityMode
	if priorityMode == "" {
		priorityMode = priorityModeHighest
	}
	proposalTargetMode := n.proposalTargetMode
	if proposalTargetMode == "" {
		proposalTargetMode = priorityMode
	}
	attackMode := n.attackMode
	if attackMode == "" {
		attackMode = attackModeEquivocate
	}
	filter := &AdvancedPriorityProposerEquivocationFilter{
		nodeID:                  nodeID,
		fuzzer:                  fuzzer,
		decisionWindowTicks:     n.decisionWindowTicks,
		quorumSize:              n.quorumSize,
		targetMode:              n.targetMode,
		priorityMode:            priorityMode,
		proposalTargetMode:      proposalTargetMode,
		attackMode:              attackMode,
		deadlineAware:           n.deadlineAware,
		globalCommOverheadTicks: n.globalCommOverheadTicks,
		altVotes:                make(map[highestPriorityVoteKey][]byte),
		shared:                  n.shared,
	}
	filter.Init()
	return filter
}

func (n *AdvancedPriorityProposerEquivocationFilter) Tick(newClockTime int) bool {
	n.currentTick = newClockTime
	if n.attackMode == attackModeBenign {
		received := n.processUpstreamBuffer()
		sentQueued := n.processDownstreamBuffer()
		ticked := n.upstream.Tick(newClockTime)
		return ticked || received || sentQueued
	}
	n.shared.finalizeRounds(newClockTime, n.priorityMode)

	sent := false
	kept := n.pending[:0]
	for _, pending := range n.pending {
		if n.attackMode == attackModeEquivocate && pending.tag == protocol.AgreementVoteTag && len(pending.altData) == 0 && n.isAttackTargetPending(pending) {
			kept = append(kept, pending)
			continue
		}

		if n.proposalTargetMode == proposalTargetSelectionAll {
			released, keep := n.releaseAllTargetPending(pending)
			if keep {
				kept = append(kept, pending)
			}
			sent = sent || released
			continue
		}

		decision, ready := n.shared.decisionFor(pending.key)
		if !ready {
			kept = append(kept, pending)
			continue
		}

		if pending.relay {
			n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
			sent = true
			continue
		}

		if !decision.Applicable || pending.sender != decision.HighestSender {
			n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
			sent = true
			continue
		}

		releaseTick := n.releaseTickForPending(pending.sourceNode, pending.key, decision, true)
		n.shared.updateReleaseTick(pending.key, releaseTick)
		if newClockTime < releaseTick {
			kept = append(kept, pending)
			continue
		}

		if pending.sourceNode != decision.HighestSource {
			_, branch, ok := n.shared.branchForSelectedProposal(pending.key, pending.sender, pending.digest)
			if ok && n.forwardSelectedBranch(pending.sourceNode, pending.targetNode, decision.HighestSource, branch, pending.tag, pending.data) {
				sent = true
			}
			continue
		}

		if pending.targetNode < 0 {
			for targetNode := 0; targetNode < n.fuzzer.nodesCount; targetNode++ {
				if targetNode == pending.sourceNode {
					continue
				}
				sendOriginal, sendAlternate := n.targetAssignments(pending.sourceNode, targetNode)
				if sendOriginal {
					n.enqueueDownstream(pending.sourceNode, targetNode, pending.tag, pending.data)
					sent = true
				}
				if n.attackMode == attackModeEquivocate && sendAlternate && len(pending.altData) > 0 {
					n.enqueueDownstream(pending.sourceNode, targetNode, pending.tag, pending.altData)
					sent = true
				}
			}
			continue
		}

		sendOriginal, sendAlternate := n.targetAssignments(pending.sourceNode, pending.targetNode)
		if sendOriginal {
			n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
			sent = true
		}
		if n.attackMode == attackModeEquivocate && sendAlternate && len(pending.altData) > 0 {
			n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.altData)
			sent = true
		}
	}
	n.pending = kept

	received := n.processUpstreamBuffer()
	sentQueued := n.processDownstreamBuffer()
	ticked := n.upstream.Tick(newClockTime)
	return ticked || received || sentQueued || sent
}

func (n *AdvancedPriorityProposerEquivocationFilter) isAttackTargetPending(pending highestPriorityPendingMessage) bool {
	if n.proposalTargetMode == proposalTargetSelectionAll {
		_, _, _, ok := n.shared.branchForAnyProposal(pending.key, pending.sender, pending.digest)
		return ok
	}
	decision, ready := n.shared.decisionFor(pending.key)
	return ready && decision.Applicable && pending.sender == decision.HighestSender
}

func (n *AdvancedPriorityProposerEquivocationFilter) releaseAllTargetPending(pending highestPriorityPendingMessage) (released bool, keep bool) {
	decision, ready := n.shared.decisionFor(pending.key)
	if !ready {
		return false, true
	}
	if pending.relay {
		n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
		return true, false
	}
	if !decision.Applicable {
		n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
		return true, false
	}

	state, sourceNode, branch, ok := n.shared.branchForAnyProposal(pending.key, pending.sender, pending.digest)
	if !ok {
		n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
		return true, false
	}
	releaseTick := n.releaseTickForPending(sourceNode, pending.key, state, true)
	n.shared.updateReleaseTick(pending.key, releaseTick)
	if n.currentTick < releaseTick {
		return false, true
	}
	if pending.sourceNode != sourceNode {
		return n.forwardSelectedBranch(pending.sourceNode, pending.targetNode, sourceNode, branch, pending.tag, pending.data), false
	}
	return n.releaseSplitPending(pending, sourceNode), false
}

func (n *AdvancedPriorityProposerEquivocationFilter) releaseSplitPending(pending highestPriorityPendingMessage, selectedSource int) bool {
	sent := false
	if pending.targetNode < 0 {
		for targetNode := 0; targetNode < n.fuzzer.nodesCount; targetNode++ {
			if targetNode == pending.sourceNode {
				continue
			}
			sendOriginal, sendAlternate := n.targetAssignments(selectedSource, targetNode)
			if sendOriginal {
				n.enqueueDownstream(pending.sourceNode, targetNode, pending.tag, pending.data)
				sent = true
			}
			if n.attackMode == attackModeEquivocate && sendAlternate && len(pending.altData) > 0 {
				n.enqueueDownstream(pending.sourceNode, targetNode, pending.tag, pending.altData)
				sent = true
			}
		}
		return sent
	}

	sendOriginal, sendAlternate := n.targetAssignments(selectedSource, pending.targetNode)
	if sendOriginal {
		n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.data)
		sent = true
	}
	if n.attackMode == attackModeEquivocate && sendAlternate && len(pending.altData) > 0 {
		n.enqueueDownstream(pending.sourceNode, pending.targetNode, pending.tag, pending.altData)
		sent = true
	}
	return sent
}

func (n *AdvancedPriorityProposerEquivocationFilter) releaseTickForPending(sourceNode int, key highestPriorityRoundKey, state highestPriorityRoundState, requireDecision bool) int {
	if !n.deadlineAware {
		if requireDecision {
			return state.DecisionTick
		}
		return state.FirstSeenTick
	}
	return n.deadlineAwareReleaseTickForState(state, n.proposalDeadlineTicks(sourceNode, key), requireDecision)
}

func (n *AdvancedPriorityProposerEquivocationFilter) deadlineAwareReleaseTickForState(state highestPriorityRoundState, proposalDeadlineTicks int, requireDecision bool) int {
	deadlineTick := state.ProposalDeadlineTick
	if deadlineTick == 0 {
		deadlineTick = state.FirstSeenTick + proposalDeadlineTicks
	}
	releaseTick := deadlineTick - n.deadlineAwareSchedulingOverheadTicks() - 1
	if requireDecision && releaseTick < state.DecisionTick {
		releaseTick = state.DecisionTick
	}
	if releaseTick < state.FirstSeenTick {
		releaseTick = state.FirstSeenTick
	}
	return releaseTick
}

func (n *AdvancedPriorityProposerEquivocationFilter) communicationOverheadTicks() int {
	if n.globalCommOverheadTicks <= 0 {
		return 0
	}
	// Messages pass through this filter once while leaving the sender and once
	// while entering the recipient.
	return 2 * n.globalCommOverheadTicks
}

func (n *AdvancedPriorityProposerEquivocationFilter) deadlineAwareSchedulingOverheadTicks() int {
	return n.communicationOverheadTicks()
}

func (n *AdvancedPriorityProposerEquivocationFilter) enqueueDownstream(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	if n.globalCommOverheadTicks <= 0 {
		n.downstream.SendMessage(sourceNode, targetNode, tag, data)
		return
	}
	n.downMutex.Lock()
	heap.Push(&n.downStreamMessageQueue, &QueueItem{
		priority: n.currentTick + n.globalCommOverheadTicks,
		message: AlgoMessage{
			sourceNode: sourceNode,
			targetNode: targetNode,
			tag:        tag,
			data:       data,
		},
	})
	n.downMutex.Unlock()
}

func (n *AdvancedPriorityProposerEquivocationFilter) enqueueUpstream(sourceNode int, tag protocol.Tag, data []byte) {
	if n.globalCommOverheadTicks <= 0 {
		n.deliverUpstream(sourceNode, tag, data)
		return
	}
	n.upMutex.Lock()
	heap.Push(&n.upStreamMessageQueue, &QueueItem{
		priority: n.currentTick + n.globalCommOverheadTicks,
		message: AlgoMessage{
			sourceNode: sourceNode,
			tag:        tag,
			data:       data,
		},
	})
	n.upMutex.Unlock()
}

func (n *AdvancedPriorityProposerEquivocationFilter) processDownstreamBuffer() bool {
	n.downMutex.Lock()
	defer n.downMutex.Unlock()
	sent := false
	for n.downStreamMessageQueue.Len() > 0 {
		item := heap.Pop(&n.downStreamMessageQueue).(*QueueItem)
		if item.priority > n.currentTick {
			heap.Push(&n.downStreamMessageQueue, item)
			break
		}
		n.downstream.SendMessage(item.message.sourceNode, item.message.targetNode, item.message.tag, item.message.data)
		sent = true
	}
	return sent
}

func (n *AdvancedPriorityProposerEquivocationFilter) processUpstreamBuffer() bool {
	n.upMutex.Lock()
	defer n.upMutex.Unlock()
	received := false
	for n.upStreamMessageQueue.Len() > 0 {
		item := heap.Pop(&n.upStreamMessageQueue).(*QueueItem)
		if item.priority > n.currentTick {
			heap.Push(&n.upStreamMessageQueue, item)
			break
		}
		n.deliverUpstream(item.message.sourceNode, item.message.tag, item.message.data)
		received = true
	}
	return received
}

func (n *AdvancedPriorityProposerEquivocationFilter) deliverUpstream(sourceNode int, tag protocol.Tag, data []byte) {
	if tag == protocol.ProposalPayloadTag && n.attackMode != attackModeBenign {
		n.recordLocalProposalView(data)
	}
	n.upstream.ReceiveMessage(sourceNode, tag, data)
}

func (n *AdvancedPriorityProposerEquivocationFilter) Unmarshal(b []byte) NetworkFilterFactory {
	var jsonConfig advancedPriorityProposerEquivocationFilterJSON
	if err := json.Unmarshal(b, &jsonConfig); err != nil {
		return nil
	}
	if jsonConfig.Name != configurableProposerEquivocationFilterName {
		return nil
	}
	if jsonConfig.DecisionWindowTicks < 0 || jsonConfig.QuorumSize < 0 || jsonConfig.GlobalCommOverheadTicks < 0 {
		return nil
	}

	targetMode := jsonConfig.TargetMode
	if jsonConfig.DeliveryTargetSelection != "" {
		targetMode = jsonConfig.DeliveryTargetSelection
	}
	if targetMode == "" {
		targetMode = highestPriorityTargetHalf
	}
	if targetMode == "50%" {
		targetMode = highestPriorityTargetHalf
	}
	if targetMode == deliveryTargetSelectionThreshold {
		targetMode = highestPriorityTargetQuorum
	}
	if targetMode != highestPriorityTargetHalf && targetMode != highestPriorityTargetQuorum {
		return nil
	}

	proposalTargetMode := jsonConfig.ProposalTargetSelection
	if proposalTargetMode == "" {
		proposalTargetMode = jsonConfig.PriorityMode
	}
	if proposalTargetMode == "" {
		proposalTargetMode = priorityModeHighest
	}
	if proposalTargetMode != priorityModeHighest && proposalTargetMode != priorityModeLowest && proposalTargetMode != proposalTargetSelectionAll {
		return nil
	}

	attackMode := jsonConfig.AttackMode
	if attackMode == "" {
		attackMode = attackModeEquivocate
	}
	if attackMode != attackModeEquivocate && attackMode != attackModePartialDelivery && attackMode != attackModeBenign {
		return nil
	}

	priorityMode := proposalTargetMode
	if priorityMode == proposalTargetSelectionAll {
		priorityMode = priorityModeHighest
	}
	return &AdvancedPriorityProposerEquivocationFilter{
		decisionWindowTicks:     jsonConfig.DecisionWindowTicks,
		quorumSize:              jsonConfig.QuorumSize,
		targetMode:              targetMode,
		priorityMode:            priorityMode,
		proposalTargetMode:      proposalTargetMode,
		attackMode:              attackMode,
		deadlineAware:           jsonConfig.DeadlineAware,
		globalCommOverheadTicks: jsonConfig.GlobalCommOverheadTicks,
	}
}

func (n *AdvancedPriorityProposerEquivocationFilter) isPayloadSender(sourceNode int, payload agreement.TransmittedPayload) bool {
	return n.isAddressSender(sourceNode, payload.PriorVote.R.Sender)
}

func (n *AdvancedPriorityProposerEquivocationFilter) isAddressSender(sourceNode int, sender basics.Address) bool {
	if n.fuzzer == nil || sourceNode < 0 || sourceNode >= len(n.fuzzer.accounts) {
		return false
	}
	return n.fuzzer.accounts[sourceNode].Parent == sender
}

func (n *AdvancedPriorityProposerEquivocationFilter) recordLocalProposalView(data []byte) {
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

func (n *AdvancedPriorityProposerEquivocationFilter) makeEquivocatingProposalPayload(sourceNode int, data []byte) ([]byte, []byte, crypto.Digest, bool) {
	var payload agreement.TransmittedPayload
	if err := protocol.Decode(data, &payload); err != nil {
		return nil, nil, crypto.Digest{}, false
	}

	altPayload := payload
	altPayload.Block.BlockHeader.TimeStamp++

	uv := altPayload.PriorVote
	uv.R.Proposal.BlockDigest = altPayload.Block.Digest()
	uv.R.Proposal.EncodingDigest = equivocationProposalEncodingDigest(altPayload)

	account := n.fuzzer.accounts[sourceNode]
	proto, err := n.fuzzer.ledgers[sourceNode].ConsensusParams(uv.R.Round)
	if err != nil {
		return nil, nil, crypto.Digest{}, false
	}
	keyDilution := account.KeyDilution
	if keyDilution == 0 {
		keyDilution = proto.DefaultKeyDilution
	}

	uv.Sig = account.VotingSecrets().Sign(basics.OneTimeIDForRound(uv.R.Round, keyDilution), uv.R)
	if uv.Sig == (crypto.OneTimeSignature{}) {
		return nil, nil, crypto.Digest{}, false
	}

	altPayload.PriorVote = uv
	return protocol.Encode(&altPayload), protocol.Encode(&uv), uv.R.Proposal.BlockDigest, true
}

func (n *AdvancedPriorityProposerEquivocationFilter) deferRelayUntilDecision(sourceNode, targetNode int, tag protocol.Tag, data []byte, sender basics.Address, digest crypto.Digest, key highestPriorityRoundKey) bool {
	if n.shared == nil || !n.shared.hasRound(key) {
		return false
	}
	if _, ready := n.shared.decisionFor(key); ready {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return true
	}

	n.pending = append(n.pending, highestPriorityPendingMessage{
		key:        key,
		sourceNode: sourceNode,
		targetNode: targetNode,
		sender:     sender,
		digest:     digest,
		tag:        tag,
		data:       data,
		relay:      true,
	})
	return true
}

func (n *AdvancedPriorityProposerEquivocationFilter) forwardSelectedBranch(sourceNode, targetNode, selectedSource int, branch string, tag protocol.Tag, data []byte) bool {
	sent := false
	if targetNode < 0 {
		for peer := 0; peer < n.fuzzer.nodesCount; peer++ {
			if peer == sourceNode {
				continue
			}
			if n.branchAssignedToTarget(selectedSource, peer, branch) {
				n.enqueueDownstream(sourceNode, peer, tag, data)
				sent = true
			}
		}
		return sent
	}

	if n.branchAssignedToTarget(selectedSource, targetNode, branch) {
		n.enqueueDownstream(sourceNode, targetNode, tag, data)
		return true
	}
	return false
}

func (n *AdvancedPriorityProposerEquivocationFilter) branchAssignedToTarget(selectedSource, targetNode int, branch string) bool {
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

func (n *AdvancedPriorityProposerEquivocationFilter) verifyProposalCredential(sourceNode int, payload agreement.TransmittedPayload) (committee.Credential, bool) {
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

func (n *AdvancedPriorityProposerEquivocationFilter) targetAssignments(sourceNode, targetNode int) (sendOriginal, sendAlternate bool) {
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

func (n *AdvancedPriorityProposerEquivocationFilter) quorumTargetAssignmentsForSource(sourceNode, targetNode int) (sendOriginal, sendAlternate bool) {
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

func (n *AdvancedPriorityProposerEquivocationFilter) peerOrderIndex(sourceNode, targetNode int) int {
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

func (n *AdvancedPriorityProposerEquivocationFilter) quorumRecipientCount(peerCount int) int {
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

func advancedPriorityThresholdRecipientCount(nodesCount int) int {
	if nodesCount <= 0 {
		return 0
	}
	return (4*nodesCount + 4) / 5
}

func (n *AdvancedPriorityProposerEquivocationFilter) proposalDeadlineTicks(sourceNode int, key highestPriorityRoundKey) int {
	if n.fuzzer == nil || sourceNode < 0 || sourceNode >= len(n.fuzzer.ledgers) {
		return 0
	}
	version, err := n.fuzzer.ledgers[sourceNode].ConsensusVersion(key.Round)
	if err != nil {
		return 0
	}
	return durationToTicks(proposalFreezeTimeoutForPeriod(key.Period, version), n.fuzzer.tickGranularity)
}

func (n *AdvancedPriorityProposerEquivocationFilter) Snapshot() highestPriorityInspectorSnapshot {
	snapshot := highestPriorityInspectorSnapshot{
		Enabled:             true,
		TargetMode:          n.targetMode,
		PriorityMode:        n.proposalTargetMode,
		AttackMode:          n.attackMode,
		DelayTicks:          0,
		UpStreamTickDelay:   n.globalCommOverheadTicks,
		DecisionWindowTicks: n.decisionWindowTicks,
		QuorumSize:          n.quorumSize,
	}
	if n.shared == nil {
		return snapshot
	}
	return n.shared.snapshot(snapshot)
}

func init() {
	registeredFilterFactories = append(registeredFilterFactories, &AdvancedPriorityProposerEquivocationFilter{})
}
