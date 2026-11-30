// guard.mjs - QDay Guard: a scoped AI payment agent whose limits live on chain.
// QoreChain diana testnet only (chain qorechain-diana, EVM 9800). Testnet keys only.
//
// Three roles:
//   owner  holds the money, signs with both keys (secp256k1 + ML-DSA-87),
//          links the agent, writes the rules, can revoke in one transaction.
//   agent  an ed25519 key held by the agent process. It can only ask the chain
//          to spend from the owner account inside the on-chain rules.
//   gas    a small relayer wallet that submits agent requests and pays fees.
//          It never holds owner funds.
//
// Defense in depth: this CLI also checks a local allowlist and invoice hashes
// before asking the chain. Those checks are advisory only - if this process is
// compromised or buggy, the chain still enforces per-payment and daily limits,
// the send-only permission, and the expiry. Revocation is one owner tx.
//
//   node guard.mjs init | owner-init | whoami | balance
//   node guard.mjs register owner|gas
//   node guard.mjs link <perTxQOR> <dailyQOR> [hours]
//   node guard.mjs rules | audit
//   node guard.mjs pay <to> <QOR> [memo]
//   node guard.mjs run <invoices.json>
//   node guard.mjs drill        over-limit attempt, expects chain refusal
//   node guard.mjs revoke
import { readFileSync, writeFileSync, appendFileSync, existsSync, mkdirSync, chmodSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { StargateClient } from "@cosmjs/stargate";
import { ed25519 } from "@noble/curves/ed25519";
import {
  EthNativeSigner, deriveUnifiedAccount, generateMnemonic, fetchPqcStatus,
  buildRegisterPqcKeyMsg, signProofOfPossession,
  signAuthenticatorLinkEd25519, linkAuthenticatorMsgs, revokeAuthenticatorMsg,
  buildPhantomExecuteCosmos, fetchAuthNonce, fetchSpendingRules, fetchAuthenticators,
  decodeAuthenticatorExecutions,
} from "@qorechain/sdk";

const CHAIN_ID = "qorechain-diana";
const REST = process.env.QORE_REST ?? "https://api-testnet.qore.host";
const RPC = process.env.QORE_RPC ?? "https://rpc-testnet.qore.host";
const EXPLORER = "https://explore.qore.network/tx/";
const DIR = process.env.QDAY_DIR ?? join(homedir(), ".config", "qday-guard");
const OWNER_ENV = process.env.OWNER_ENV ?? join(DIR, "owner.env");
const AGENT_ENV = process.env.AGENT_ENV ?? join(DIR, "agent.env");
const POLICY = process.env.GUARD_POLICY ?? join(process.cwd(), "policy.json");
const RECEIPTS = process.env.GUARD_RECEIPTS ?? join(process.cwd(), "receipts.jsonl");

const readEnv = (file) => {
  if (!existsSync(file)) throw new Error(`missing ${file}: run init / owner-init first`);
  return Object.fromEntries(readFileSync(file, "utf8").split("\n").filter((l) => /^[A-Z0-9_]+=/.test(l))
    .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1).replace(/^"(.*)"$/, "$1")]));
};
const writeSecret = (file, lines) => {
  mkdirSync(DIR, { recursive: true, mode: 0o700 });
  if (existsSync(file)) throw new Error(`${file} already exists; not overwriting`);
  writeFileSync(file, lines.join("\n") + "\n", { mode: 0o600 });
  chmodSync(file, 0o600);
};
const toUqor = (qor) => {
  if (!/^\d+(\.\d{1,6})?$/.test(String(qor))) throw new Error(`amount in QOR, e.g. 1 or 0.5 (got "${qor}")`);
  const [i, f = ""] = String(qor).split(".");
  return (BigInt(i) * 1000000n + BigInt((f + "000000").slice(0, 6))).toString();
};
const fmt = (uqor) => `${(Number(uqor) / 1e6).toLocaleString("en-US", { maximumFractionDigits: 6 })} QOR`;
const hex = (b) => Buffer.from(b).toString("hex");
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const receipt = (entry) => appendFileSync(RECEIPTS, JSON.stringify({ at: new Date().toISOString(), ...entry }) + "\n");

const owner = async () => deriveUnifiedAccount(readEnv(OWNER_ENV).QORE_MNEMONIC, 0);
const gas = async () => deriveUnifiedAccount(readEnv(AGENT_ENV).GAS_MNEMONIC, 0);
const agentKey = () => {
  const sk = Uint8Array.from(Buffer.from(readEnv(AGENT_ENV).AGENT_ED25519_KEY, "hex"));
  const pk = ed25519.getPublicKey(sk);
  return { sk, pk, wallet: { publicKey: pk, async signMessage(m) { return { signature: ed25519.sign(m, sk) }; } } };
};
const policy = () => existsSync(POLICY) ? JSON.parse(readFileSync(POLICY, "utf8")) : { allowlist: [] };

async function getJson(path) {
  const r = await fetch(`${REST}${path}`);
  return r.status === 200 ? r.json() : null;
}
async function balance(addr) {
  const b = await getJson(`/cosmos/bank/v1beta1/balances/${addr}`);
  return b?.balances?.find((x) => x.denom === "uqor")?.amount ?? "0";
}

async function broadcast(acc, messages, memo, mode = "hybrid") {
  const a = await getJson(`/cosmos/auth/v1beta1/accounts/${acc.cosmos}`);
  const base = a?.account?.base_account ?? a?.account ?? {};
  const signer = new EthNativeSigner(acc, { signMode: mode, rest: REST });
  const transport = await StargateClient.connect(RPC);
  const req = { chainId: CHAIN_ID, accountNumber: BigInt(base.account_number ?? 0), sequence: BigInt(base.sequence ?? 0), memo, messages };
  try {
    let gasLimit = 800000;
    try { const sim = await signer.simulate?.(transport, req); if (sim) gasLimit = Math.ceil(Number(sim) * 1.4); } catch { /* keep default */ }
    const fee = { amount: [{ denom: "uqor", amount: String(Math.ceil(gasLimit * 0.15)) }], gas: String(gasLimit) };
    return await signer.signAndBroadcast(transport, { ...req, fee });
  } finally { transport.disconnect(); }
}

async function onChain(hash) {
  for (let i = 0; i < 20; i++) {
    const t = await getJson(`/cosmos/tx/v1beta1/txs/${hash}`);
    if (t) {
      const ev = t.tx_response.events.filter((e) => e.type === "pqc_hybrid_verify")
        .map((e) => Object.fromEntries(e.attributes.map((x) => [x.key, x.value])));
      return { code: t.tx_response.code, events: t.tx_response.events, hybrid: ev.some((e) => e.status === "verified") };
    }
    await new Promise((s) => setTimeout(s, 3000));
  }
  return null;
}

// Advisory local gate. The chain is the authority; this only stops obviously
// wrong requests early and leaves an audit trail when it fires.
function localGate(to, qor) {
  const p = policy();
  if (Array.isArray(p.allowlist) && p.allowlist.length && !p.allowlist.includes(to)) {
    receipt({ kind: "local-refusal", to, qor: String(qor), reason: "recipient not in allowlist" });
    throw new Error(`local gate: ${to} is not in the allowlist (chain limits still apply to allowed recipients)`);
  }
}

const cmds = {
  async init() {
    const sk = randomBytes(32);
    const gasMnemonic = generateMnemonic(256);
    writeSecret(AGENT_ENV, [
      "# QDay Guard agent keys. QoreChain diana TESTNET only. Never fund on mainnet.",
      `AGENT_ED25519_KEY=${sk.toString("hex")}`,
      `GAS_MNEMONIC="${gasMnemonic}"`,
    ]);
    const g = await deriveUnifiedAccount(gasMnemonic, 0);
    console.log(`agent key   ed25519 ${hex(ed25519.getPublicKey(sk)).slice(0, 16)}...  (saved in ${AGENT_ENV})`);
    console.log(`gas wallet  ${g.cosmos}`);
    console.log(`\nNext: fund the gas wallet from the faucet, then: node guard.mjs register gas`);
  },
  async "owner-init"() {
    const m = generateMnemonic(256);
    writeSecret(OWNER_ENV, ["# QDay Guard owner account. QoreChain diana TESTNET only.", `QORE_MNEMONIC="${m}"`]);
    console.log(`owner       ${(await deriveUnifiedAccount(m, 0)).cosmos}  (saved in ${OWNER_ENV})`);
  },
  async whoami() {
    const o = existsSync(OWNER_ENV) ? (await owner()).cosmos : "(no owner yet)";
    console.log(`owner       ${o}`);
    if (existsSync(AGENT_ENV)) {
      console.log(`agent key   ed25519 ${hex(agentKey().pk).slice(0, 16)}...`);
      console.log(`gas wallet  ${(await gas()).cosmos}`);
    }
  },
  async register(who) {
    const acc = who === "gas" ? await gas() : await owner();
    const st = await fetchPqcStatus({ rest: REST, address: acc.cosmos });
    if (st.registered) { console.log(`${acc.cosmos}: ML-DSA-87 key already registered`); return; }
    const pop = signProofOfPossession({ chainId: CHAIN_ID, account: acc.cosmos, keypair: acc.pqc });
    const msg = buildRegisterPqcKeyMsg(acc.cosmos, { pqcKeypair: acc.pqc, proofOfPossession: pop });
    const res = await broadcast(acc, [msg], "register ML-DSA-87 key", "classical");
    console.log(res.code === 0 ? `${acc.cosmos}: ML-DSA-87 key registered  ${res.transactionHash}` : `REFUSED code ${res.code}: ${res.rawLog}`);
    receipt({ kind: "register", who, address: acc.cosmos, tx: res.transactionHash, code: res.code });
    if (res.code) process.exitCode = 1;
  },
  async link(perTx, daily, hours = "24") {
    const o = await owner(), k = agentKey();
    const proof = signAuthenticatorLinkEd25519({ chainId: CHAIN_ID, account: o.cosmos, privateKey: k.sk });
    const msgs = linkAuthenticatorMsgs({
      owner: o.cosmos, chainId: CHAIN_ID, ...proof,
      permissions: ["send"],
      expiryUnix: Math.floor(Date.now() / 1000) + Number(hours) * 3600,
      label: "qday-guard agent",
      spendingRule: { id: "guard", enabled: true, perTxLimit: toUqor(perTx), dailyLimit: toUqor(daily), allowedDenoms: ["uqor"] },
    });
    const res = await broadcast(o, msgs, "link qday-guard agent");
    if (res.code) { console.log(`REFUSED code ${res.code}: ${res.rawLog}`); process.exitCode = 1; return; }
    const c = await onChain(res.transactionHash);
    console.log(`agent linked to ${o.cosmos}`);
    console.log(`  may do      send QOR only`);
    console.log(`  per payment ${perTx} QOR   per day ${daily} QOR   expires in ${hours} h`);
    console.log(`  owner tx    ${res.transactionHash}  ${c?.hybrid ? "hybrid ML-DSA-87: verified" : ""}`);
    receipt({ kind: "link", owner: o.cosmos, perTx, daily, hours, tx: res.transactionHash, hybridVerified: !!c?.hybrid });
  },
  async rules() {
    const o = await owner(), k = agentKey();
    const [r, auths, n] = await Promise.all([
      fetchSpendingRules({ rest: REST, address: o.cosmos }),
      fetchAuthenticators({ rest: REST, address: o.cosmos }),
      fetchAuthNonce({ rest: REST, address: o.cosmos, pubkey: k.pk }),
    ]);
    const me = auths.find((a) => a.pubkeyHex.toLowerCase() === hex(k.pk));
    console.log(`account ${o.cosmos}  balance ${fmt(await balance(o.cosmos))}`);
    for (const x of r.rules) console.log(`  rule "${x.id}" ${x.enabled ? "on" : "off"}: per payment ${fmt(x.perTxLimit)}, per day ${fmt(x.dailyLimit)}, denoms ${x.allowedDenoms.join(",") || "any"}`);
    if (!me) { console.log("  agent key: not linked"); return; }
    console.log(`  agent key: ${me.revoked ? "REVOKED" : "linked"}, may: ${me.permissions.join(",")}, expires ${new Date(Number(me.expiryUnix) * 1000).toISOString().slice(0, 16)}Z, payments made: ${n.nonce}`);
  },
  async audit() {
    const o = await owner(), g = await gas();
    const [po, pg] = await Promise.all([
      fetchPqcStatus({ rest: REST, address: o.cosmos }),
      fetchPqcStatus({ rest: REST, address: g.cosmos }),
    ]);
    console.log(`owner ${o.cosmos}`);
    console.log(`  balance ${fmt(await balance(o.cosmos))}  PQ key registered: ${!!po.registered}`);
    console.log(`gas   ${g.cosmos}`);
    console.log(`  balance ${fmt(await balance(g.cosmos))}  PQ key registered: ${!!pg.registered}`);
    await cmds.rules();
  },
  async pay(to, qor, memo = "guard payment") {
    localGate(to, qor);
    const o = await owner(), g = await gas(), k = agentKey();
    const { nonce } = await fetchAuthNonce({ rest: REST, address: o.cosmos, pubkey: k.pk });
    const msg = await buildPhantomExecuteCosmos({ wallet: k.wallet, relayer: g.cosmos, chainId: CHAIN_ID, account: o.cosmos, to, amount: `${toUqor(qor)}uqor`, nonce });
    let res;
    try { res = await broadcast(g, [msg], memo); } catch (e) {
      const why = String(e?.message ?? e).match(/: ([^:()]*(revoked|expired|not permitted)[^()]*)\)/)?.[1] ?? String(e?.message ?? e);
      console.log(`  ${qor} QOR -> ${to.slice(0, 14)}...  REFUSED BY THE CHAIN: ${why}`);
      receipt({ kind: "pay", to, qor: String(qor), result: "refused", reason: why });
      process.exitCode = 1; return false;
    }
    if (res.code) { console.log(`  ${qor} QOR -> ${to}: REFUSED code ${res.code}: ${res.rawLog}`); receipt({ kind: "pay", to, qor: String(qor), result: "refused", tx: res.transactionHash, code: res.code }); process.exitCode = 1; return false; }
    const c = await onChain(res.transactionHash);
    const [x] = decodeAuthenticatorExecutions({ msgResponses: res.msgResponses ?? [], events: c?.events ?? res.events ?? [] }, [msg]);
    if (x && !x.success) {
      console.log(`  ${qor} QOR -> ${to.slice(0, 14)}...  REFUSED BY THE CHAIN: ${x.reason || x.vmError || "execution failed"}`);
      console.log(`      ${EXPLORER}${res.transactionHash}`);
      receipt({ kind: "pay", to, qor: String(qor), result: "refused", tx: res.transactionHash, reason: x.reason || x.vmError || "execution failed" });
      return false;
    }
    console.log(`  ${qor} QOR -> ${to.slice(0, 14)}...  PAID  (${memo})${c?.hybrid ? "  hybrid ML-DSA-87: verified" : ""}`);
    console.log(`      ${EXPLORER}${res.transactionHash}`);
    receipt({ kind: "pay", to, qor: String(qor), result: "paid", tx: res.transactionHash, hybridVerified: !!c?.hybrid, memo });
    return true;
  },
  async run(file) {
    const invoices = JSON.parse(readFileSync(file, "utf8"));
    console.log(`guard: ${invoices.length} invoices to pay from ${(await owner()).cosmos}\n`);
    let paid = 0;
    for (const inv of invoices) {
      // Invoice binding: the memo carries a hash of the invoice text, so a
      // payment can be matched to exactly one invoice after the fact.
      const digest = sha256(`${inv.id}|${inv.to}|${inv.qor}|${inv.text ?? ""}`).slice(0, 16);
      console.log(`- ${inv.id}: ${inv.qor} QOR  invoice-hash ${digest}`);
      try {
        if (await cmds.pay(inv.to, String(inv.qor), `${inv.id} sha256:${digest}`)) paid++;
      } catch (e) {
        console.log(`  skipped: ${e.message}`);
      }
    }
    console.log(`\nguard: ${paid} paid, ${invoices.length - paid} refused or skipped`);
    process.exitCode = 0;
  },
  async drill() {
    // Q-Day drill: pretend the agent is compromised and tries to overspend.
    // The chain, not this code, must refuse. Uses the owner as recipient so
    // no third party is involved; the amount is far above any sane limit.
    const o = await owner();
    const target = policy().allowlist?.[0] ?? o.cosmos;
    console.log("drill: compromised agent attempts a 50 QOR payment (above the on-chain limit)");
    const ok = await cmds.pay(target, "50", "qday-drill overspend attempt");
    console.log(ok ? "drill FAILED: overspend was paid" : "drill PASSED: the chain refused the overspend");
    process.exitCode = ok ? 1 : 0;
  },
  async revoke() {
    const o = await owner(), k = agentKey();
    const res = await broadcast(o, [revokeAuthenticatorMsg({ owner: o.cosmos, scheme: "ed25519", pubkey: k.pk })], "revoke qday-guard agent");
    console.log(res.code === 0 ? `agent revoked  ${res.transactionHash}` : `REFUSED code ${res.code}: ${res.rawLog}`);
    receipt({ kind: "revoke", tx: res.transactionHash, code: res.code });
    if (res.code) process.exitCode = 1;
  },
  async balance() {
    const o = await owner(), g = await gas();
    console.log(`owner       ${o.cosmos}  ${fmt(await balance(o.cosmos))}`);
    console.log(`gas wallet  ${g.cosmos}  ${fmt(await balance(g.cosmos))}`);
  },
};

const [cmd, ...args] = process.argv.slice(2);
if (!cmds[cmd]) {
  console.log("usage: node guard.mjs init|owner-init|whoami|register owner|gas|link <perTx> <daily> [hours]|rules|audit|pay <to> <QOR> [memo]|run <invoices.json>|drill|revoke|balance");
  process.exit(cmd ? 1 : 0);
}
cmds[cmd](...args).catch((e) => { console.error(`error: ${e?.message ?? e}`); process.exitCode = 1; });
