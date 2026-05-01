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

	"github.com/algorand/go-algorand/protocol"
)

// ProposerSilenceFilter drops proposal payloads emitted by a deterministic rogue
// subset of nodes, modeling proposers that simply do not publish their block.
type ProposerSilenceFilter struct {
	NetworkFilter
	NetworkFilterFactory

	upstream   UpstreamFilter
	downstream DownstreamFilter

	nodeID              int
	fuzzer              *Fuzzer
	rogueNodePercentage int
}

type proposerSilenceFilterJSON struct {
	Name                string
	RogueNodePercentage int
}

func (n *ProposerSilenceFilter) SendMessage(sourceNode, targetNode int, tag protocol.Tag, data []byte) {
	if tag == protocol.ProposalPayloadTag && n.isRogueNode(sourceNode) {
		return
	}
	n.downstream.SendMessage(sourceNode, targetNode, tag, data)
}

func (n *ProposerSilenceFilter) GetDownstreamFilter() DownstreamFilter {
	return n.downstream
}

func (n *ProposerSilenceFilter) ReceiveMessage(sourceNode int, tag protocol.Tag, data []byte) {
	n.upstream.ReceiveMessage(sourceNode, tag, data)
}

func (n *ProposerSilenceFilter) SetDownstreamFilter(f DownstreamFilter) {
	n.downstream = f
}

func (n *ProposerSilenceFilter) SetUpstreamFilter(f UpstreamFilter) {
	n.upstream = f
}

func (n *ProposerSilenceFilter) CreateFilter(nodeID int, fuzzer *Fuzzer) NetworkFilter {
	return &ProposerSilenceFilter{
		nodeID:              nodeID,
		fuzzer:              fuzzer,
		rogueNodePercentage: n.rogueNodePercentage,
	}
}

func (n *ProposerSilenceFilter) Tick(newClockTime int) bool {
	return n.upstream.Tick(newClockTime)
}

func (n *ProposerSilenceFilter) Unmarshal(b []byte) NetworkFilterFactory {
	var jsonConfig proposerSilenceFilterJSON
	if err := json.Unmarshal(b, &jsonConfig); err != nil {
		return nil
	}
	if jsonConfig.Name != "ProposerSilenceFilter" {
		return nil
	}
	if jsonConfig.RogueNodePercentage < 0 || jsonConfig.RogueNodePercentage > 100 {
		return nil
	}
	return &ProposerSilenceFilter{
		rogueNodePercentage: jsonConfig.RogueNodePercentage,
	}
}

func (n *ProposerSilenceFilter) isRogueNode(nodeID int) bool {
	if n.rogueNodePercentage <= 0 {
		return false
	}
	rogueNodes := n.fuzzer.nodesCount * n.rogueNodePercentage / 100
	if rogueNodes == 0 {
		rogueNodes = 1
	}
	if rogueNodes > n.fuzzer.nodesCount {
		rogueNodes = n.fuzzer.nodesCount
	}
	return nodeID < rogueNodes
}

func init() {
	registeredFilterFactories = append(registeredFilterFactories, &ProposerSilenceFilter{})
}
