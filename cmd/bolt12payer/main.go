// Command bolt12payer is the Bitcoin Agents external BOLT12 payer. This
// LND release creates and receives offers but ships no payer RPC, so the
// payer side lives here: decode the offer, build and sign an invoice
// request, send it in an onion message through the payer node, validate
// the invoice reply, then pay the blinded payment path over the real
// channel with QueryRoutes and SendToRouteV2. Regtest only in this
// harness. Macaroon bytes are read from a file and never printed.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	sphinx "github.com/lightningnetwork/lightning-onion"
	"github.com/lightningnetwork/lnd/bolt12"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/record"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/tlv"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "BOLT12 PAYER FAILED: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		fatal("%s: %v", what, err)
	}
}

func main() {
	offerBytes, err := os.ReadFile(os.Getenv("BOLT12_OFFER_FILE"))
	must(err, "read offer file")
	offerStr := strings.TrimSpace(string(offerBytes))
	amountMsat := uint64(1000000)
	if v := os.Getenv("BOLT12_AMOUNT_MSAT"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		must(err, "parse amount")
		amountMsat = n
	}
	rpcAddr := os.Getenv("ALICE_RPC")
	if rpcAddr == "" {
		rpcAddr = "127.0.0.1:10009"
	}
	macRaw, err := os.ReadFile(os.Getenv("ALICE_MACAROON"))
	must(err, "read macaroon file")

	conn, err := grpc.NewClient(rpcAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(
			&tls.Config{InsecureSkipVerify: true})), // local regtest node
	)
	must(err, "dial payer node")
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx,
		"macaroon", hex.EncodeToString(macRaw))

	ln := lnrpc.NewLightningClient(conn)
	routerClient := routerrpc.NewRouterClient(conn)

	info, err := ln.GetInfo(ctx, &lnrpc.GetInfoRequest{})
	must(err, "getinfo")
	payerPubBytes, err := hex.DecodeString(info.IdentityPubkey)
	must(err, "decode payer pubkey")
	payerPub, err := btcec.ParsePubKey(payerPubBytes)
	must(err, "parse payer pubkey")
	if len(info.Chains) == 0 || info.Chains[0].Network != "regtest" {
		fatal("payer node is not on regtest, refusing")
	}

	genesis := chaincfg.RegressionNetParams.GenesisHash
	offer, err := bolt12.DecodeOfferString(offerStr, time.Now(), *genesis)
	must(err, "decode offer")
	receiverPub, err := offer.OfferIssuerID.UnwrapOrErrV(
		errors.New("offer has no public issuer id"))
	must(err, "offer issuer")
	fmt.Fprintf(os.Stderr, "offer issuer %x amount %d msat\n",
		receiverPub.SerializeCompressed()[:8], amountMsat)

	// Subscribe before sending, the stream has no backlog.
	stream, err := ln.SubscribeOnionMessages(ctx,
		&lnrpc.SubscribeOnionMessagesRequest{})
	must(err, "subscribe onion messages")

	// Build and sign the invoice request with a fresh payer key.
	payerKey, err := btcec.NewPrivateKey()
	must(err, "payer key")
	ir, err := bolt12.NewInvoiceRequestFromOffer(
		offer, payerKey.PubKey(), []byte("bitcoin-agents-payer"), *genesis)
	must(err, "invoice request from offer")
	ir.InvreqAmount = tlv.SomeRecordT(
		tlv.RecordT[tlv.TlvType82, bolt12.TUint64]{
			Val: bolt12.TUint64(amountMsat),
		})
	sig, err := bolt12.SignInvoiceRequest(ir, payerKey)
	must(err, "sign invoice request")
	ir.Signature = tlv.SomeRecordT(
		tlv.NewPrimitiveRecord[tlv.TlvType240, [64]byte](sig))
	signedIR, err := ir.EncodeSigned()
	must(err, "encode invoice request")

	// Blinded path to the receiver: one hop, the receiver itself, because
	// the offer names the node. Reply path ends at the payer node.
	emptyRouteData, err := record.EncodeBlindedRouteData(
		&record.BlindedRouteData{})
	must(err, "encode blinded route data")
	receiverSession, err := btcec.NewPrivateKey()
	must(err, "receiver session key")
	receiverPath, err := sphinx.BuildBlindedPath(receiverSession,
		[]*sphinx.HopInfo{{
			NodePub:   receiverPub,
			PlainText: emptyRouteData,
		}})
	must(err, "receiver blinded path")
	replySession, err := btcec.NewPrivateKey()
	must(err, "reply session key")
	replyPathInfo, err := sphinx.BuildBlindedPath(replySession,
		[]*sphinx.HopInfo{{
			NodePub:   payerPub,
			PlainText: emptyRouteData,
		}})
	must(err, "reply blinded path")
	replyPath, err := lnwire.NewBlindedPathFromSphinx(replyPathInfo.Path)
	must(err, "reply path conversion")

	finalTLVs := []*lnwire.FinalHopTLV{{
		TLVType: lnwire.InvoiceRequestNamespaceType,
		Value:   signedIR,
	}}
	sphinxPath, err := route.OnionMessageBlindedPathToSphinxPath(
		receiverPath.Path, replyPath, finalTLVs)
	must(err, "sphinx path")
	onionSession, err := btcec.NewPrivateKey()
	must(err, "onion session key")
	pkt, err := sphinx.NewOnionPacket(
		sphinxPath, onionSession, nil, sphinx.DeterministicPacketFiller,
		sphinx.WithMaxPayloadSize(sphinx.MaxRoutingPayloadSize))
	must(err, "onion packet")
	var buf bytes.Buffer
	must(pkt.Encode(&buf), "encode onion packet")

	_, err = ln.SendOnionMessage(ctx, &lnrpc.SendOnionMessageRequest{
		Peer:    receiverPub.SerializeCompressed(),
		PathKey: receiverPath.SessionKey.PubKey().SerializeCompressed(),
		Onion:   buf.Bytes(),
	})
	must(err, "send onion message")
	fmt.Fprintln(os.Stderr, "invoice request sent")

	// Wait for the invoice reply and validate it as a payer must.
	var invoice *bolt12.Invoice
	deadline := time.Now().Add(90 * time.Second)
	for invoice == nil && time.Now().Before(deadline) {
		msg, err := stream.Recv()
		if err != nil {
			fatal("onion message stream: %v", err)
		}
		if errBytes, ok := msg.CustomRecords[uint64(
			lnwire.InvoiceErrorNamespaceType)]; ok {
			invErr, derr := bolt12.DecodeInvoiceError(errBytes)
			if derr == nil {
				fatal("receiver refused invoice request: %s",
					invErr.ErrorMessage())
			}
			fatal("receiver sent invoice error")
		}
		invoiceBytes, ok := msg.CustomRecords[uint64(
			lnwire.InvoiceNamespaceType)]
		if !ok {
			continue
		}
		decoded, err := bolt12.DecodeInvoice(invoiceBytes)
		must(err, "decode invoice reply")
		err = bolt12.ValidateInvoiceForPayment(
			decoded, ir, time.Now(), *genesis,
			bolt12.InvoiceKnownFeatures{
				Invoice: bolt12.Bolt12Features,
				Blinded: bolt12.Bolt12Features,
			},
			receiverPub,
		)
		must(err, "validate invoice reply")
		invoice = decoded
	}
	if invoice == nil {
		fatal("no invoice reply before deadline")
	}
	fmt.Fprintln(os.Stderr, "invoice reply validated")

	// Convert the blinded payment path to RPC form and pay it.
	paths := invoice.InvoicePaths.ValOpt().UnwrapOr(
		lnwire.BlindedPaths{}).Paths
	payInfos := invoice.InvoiceBlindedPay.ValOpt().UnwrapOr(
		bolt12.BlindedPayInfos{}).Infos
	if len(paths) == 0 || len(payInfos) == 0 {
		fatal("invoice has no blinded payment path")
	}
	path, payInfo := paths[0], payInfos[0]
	hops := make([]*lnrpc.BlindedHop, len(path.Hops))
	for i, hop := range path.Hops {
		hops[i] = &lnrpc.BlindedHop{
			BlindedNode:   hop.BlindedNodeID.SerializeCompressed(),
			EncryptedData: hop.EncryptedData,
		}
	}
	blindedPath := &lnrpc.BlindedPaymentPath{
		BlindedPath: &lnrpc.BlindedPath{
			IntroductionNode: path.IntroductionNode.Bytes(),
			BlindingPoint:    path.BlindingPoint.SerializeCompressed(),
			BlindedHops:      hops,
		},
		BaseFeeMsat:         uint64(payInfo.FeeBaseMsat),
		ProportionalFeeRate: payInfo.FeeProportionalMillionths,
		TotalCltvDelta:      uint32(payInfo.CltvExpiryDelta),
		HtlcMinMsat:         payInfo.HtlcMinimumMsat,
		HtlcMaxMsat:         payInfo.HtlcMaximumMsat,
	}
	routes, err := ln.QueryRoutes(ctx, &lnrpc.QueryRoutesRequest{
		AmtMsat:             int64(amountMsat),
		BlindedPaymentPaths: []*lnrpc.BlindedPaymentPath{blindedPath},
	})
	must(err, "query routes")
	if len(routes.Routes) == 0 {
		fatal("no route to blinded payment path")
	}
	hash, err := invoice.InvoicePaymentHash.UnwrapOrErrV(
		errors.New("invoice has no payment hash"))
	must(err, "payment hash")
	attempt, err := routerClient.SendToRouteV2(ctx,
		&routerrpc.SendToRouteRequest{
			PaymentHash: hash[:],
			Route:       routes.Routes[0],
		})
	must(err, "send to route")
	if attempt.Status != lnrpc.HTLCAttempt_SUCCEEDED {
		fatal("payment attempt status %v failure %v",
			attempt.Status, attempt.Failure)
	}
	if sha256.Sum256(attempt.Preimage) != hash {
		fatal("preimage does not match payment hash")
	}
	proof := map[string]any{
		"protocol":        "bolt12",
		"status":          "real channel settled",
		"amount_msat":     amountMsat,
		"price_sats":      amountMsat / 1000,
		"payment_hash":    hex.EncodeToString(hash[:]),
		"route_total_msat": routes.Routes[0].TotalAmtMsat,
		"route_fee_msat":   routes.Routes[0].TotalFeesMsat,
		"detail": "Offer created by merchant node, invoice requested over onion message by external payer code, invoice validated, blinded payment path paid over the real channel. This LND release has no payer RPC, so the payer is Bitcoin Agents code driving generic onion and routing RPCs.",
	}
	raw, _ := json.MarshalIndent(proof, "", "  ")
	if out := os.Getenv("BOLT12_PROOF_OUT"); out != "" {
		must(os.WriteFile(out, raw, 0644), "write proof")
	}
	fmt.Println(string(raw))
	fmt.Fprintln(os.Stderr, "BOLT12 PAYER PASSED")
}
