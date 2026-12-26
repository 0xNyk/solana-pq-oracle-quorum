// Live Edgenet TransactionV2 runner for Pyth 3-of-5 VerifyPriceUpdate (2,318 B wire).
// Reads payer keypair path from EDGENET_PAYER_KEYPAIR (never committed in repo).
import {
  Keypair,
  PublicKey,
  TransactionInstruction,
  TransactionV2,
} from "@solana/web3.js";
import * as fs from "node:fs";
import { fileURLToPath } from "node:url";

const RPC = process.env.EDGENET_RPC_URL || "https://edgenet.solana.com";
const PAYER_PATH = process.env.EDGENET_PAYER_KEYPAIR;
const IX_PATH = process.env.TXV2_IX_OUT || "/tmp/pyth_3of5_txv2_ix.json";
const RECEIPTS_PATH =
  process.env.EDGENET_RECEIPTS_OUT ||
  fileURLToPath(new URL("../edgenet_receipts.json", import.meta.url));

if (!PAYER_PATH) throw new Error("Set EDGENET_PAYER_KEYPAIR");

function explorerTx(sig: string) {
  return `https://explorer.solana.com/tx/${sig}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com`;
}

async function sleep(ms: number) {
  await new Promise((r) => setTimeout(r, ms));
}

async function rpc(method: string, params: any[]) {
  const res = await fetch(RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return res.json();
}

async function main() {
  const secret = Uint8Array.from(JSON.parse(fs.readFileSync(PAYER_PATH!, "utf8")));
  const payer = await Keypair.fromSecretKey(secret);
  const spec = JSON.parse(fs.readFileSync(IX_PATH, "utf8"));
  const ixData = Buffer.from(spec.ix_data_b64, "base64");

  const ix = new TransactionInstruction({
    programId: new PublicKey(spec.program_id),
    keys: [
      { pubkey: payer.publicKey, isSigner: true, isWritable: true },
      { pubkey: new PublicKey(spec.guardian_set_pda), isSigner: false, isWritable: true },
      { pubkey: new PublicKey(spec.price_feed_pda), isSigner: false, isWritable: true },
      { pubkey: new PublicKey(spec.system_program), isSigner: false, isWritable: false },
    ],
    data: ixData,
  });

  const bh = (await rpc("getLatestBlockhash", [{ commitment: "confirmed" }])).result.value.blockhash;
  const tx = new TransactionV2({ feePayer: payer.publicKey, recentBlockhash: bh });
  tx.setConfig({ computeUnitLimit: 400_000, loadedAccountsDataSizeLimit: 2 * 1024 * 1024 });
  tx.add(ix);
  await tx.sign(payer);
  const wire = tx.serialize();

  const sendRes = await rpc("sendTransaction", [
    Buffer.from(wire).toString("base64"),
    { encoding: "base64", skipPreflight: false },
  ]);
  if (sendRes.error) {
    throw new Error("TxV2 sendTransaction failed: " + JSON.stringify(sendRes.error));
  }
  const sig = sendRes.result as string;
  let st: any = null;
  for (let i = 0; i < 120; i++) {
    const r = await rpc("getSignatureStatuses", [[sig], { searchTransactionHistory: true }]);
    st = r?.result?.value?.[0];
    if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized" || st.err)) {
      break;
    }
    await sleep(250);
  }
  if (!st || st.err) throw new Error("TxV2 failed on-chain: " + JSON.stringify(st));
  await sleep(350);

  let meta: any = null;
  for (let i = 0; i < 25; i++) {
    const r = await rpc("getTransaction", [
      sig,
      { encoding: "json", maxSupportedTransactionVersion: 2, commitment: "confirmed" },
    ]);
    if (r?.result) {
      meta = r.result;
      break;
    }
    await sleep(250);
  }

  // Verify PriceFeedState PDA on-chain
  const feedInfo = await rpc("getAccountInfo", [
    spec.price_feed_pda,
    { encoding: "base64", commitment: "confirmed" },
  ]);
  const feedRaw = Buffer.from(feedInfo.result.value.data[0], "base64");
  const magic = feedRaw.subarray(0, 4).toString("ascii");
  const price = Number(feedRaw.readBigInt64LE(40));
  const publishTime = Number(feedRaw.readBigInt64LE(64));
  const verifiedCount = feedRaw.readUInt32LE(84);

  const balAfter = (await rpc("getBalance", [payer.publicKey.toBase58(), { commitment: "confirmed" }])).result.value;

  const receipts = JSON.parse(fs.readFileSync(RECEIPTS_PATH, "utf8"));
  receipts.pyth_3of5_txv2 = {
    step: "5",
    instruction: "VerifyPriceUpdate (Pyth 3-of-5, single TransactionV2)",
    signature: sig,
    explorer_url: explorerTx(sig),
    slot: meta?.slot ?? st?.slot ?? 0,
    fee_lamports: meta?.meta?.fee ?? 0,
    compute_units_consumed: meta?.meta?.computeUnitsConsumed ?? 0,
    wire_bytes: wire.length,
    status: "confirmed",
    verified_onchain_feed: {
      magic,
      price,
      publish_time: publishTime,
      verified_count: verifiedCount,
    },
  };
  receipts.payer_balance_after_lamports = balAfter;
  fs.writeFileSync(RECEIPTS_PATH, JSON.stringify(receipts, null, 2));

  console.log(
    `[5] Pyth 3-of-5 TxV2 CONFIRMED | slot ${receipts.pyth_3of5_txv2.slot} | ${receipts.pyth_3of5_txv2.compute_units_consumed} CU | ${wire.length} B wire | price=${price} | sig=${sig}`
  );
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
