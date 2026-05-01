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
	"reflect"
	"unsafe"

	"github.com/algorand/go-algorand/agreement"
	"github.com/algorand/go-algorand/crypto"
	"github.com/algorand/go-algorand/data/basics"
	"github.com/algorand/go-algorand/data/bookkeeping"
	"github.com/algorand/go-algorand/protocol"
)

type equivocationUnauthenticatedProposal struct {
	_struct struct{} `codec:",omitempty,omitemptyarray"`

	bookkeeping.Block
	SeedProof crypto.VrfProof `codec:"sdpf"`

	OriginalPeriod   uint64         `codec:"oper"`
	OriginalProposer basics.Address `codec:"oprop"`
}

func (p equivocationUnauthenticatedProposal) ToBeHashed() (protocol.HashID, []byte) {
	return protocol.Payload, protocol.Encode(&p)
}

func equivocationProposalEncodingDigest(payload agreement.TransmittedPayload) crypto.Digest {
	proposal := reflect.ValueOf(&payload).Elem().FieldByName("unauthenticatedProposal")
	if proposal.IsValid() && proposal.CanAddr() {
		proposal = reflect.NewAt(proposal.Type(), unsafe.Pointer(proposal.UnsafeAddr())).Elem()
		toBeHashed := proposal.MethodByName("ToBeHashed")
		if toBeHashed.IsValid() {
			out := toBeHashed.Call(nil)
			if len(out) == 2 {
				hashID, hashIDOK := out[0].Interface().(protocol.HashID)
				data, dataOK := out[1].Interface().([]byte)
				if hashIDOK && dataOK {
					return crypto.Hash(append([]byte(hashID), data...))
				}
			}
		}
	}
	return crypto.HashObj(equivocationUnauthenticatedProposal{
		Block:            payload.Block,
		SeedProof:        payload.SeedProof,
		OriginalPeriod:   uint64(payload.OriginalPeriod),
		OriginalProposer: payload.OriginalProposer,
	})
}
