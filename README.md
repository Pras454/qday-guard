# QDay Guard

A scoped AI payment agent for the QoreChain Diana testnet (`qorechain-diana`,
EVM chain ID 9800) whose spending limits are enforced by the chain itself,
not by the agent's own code.

Built for **Build Before Q-Day**, Advanced Track A (AI agents).

## The problem

Give a bot your private key and its spending limits live in its own code.
One bug, one prompt injection, or one stolen server, and the limits are gone.
QDay Guard removes that failure mode: the agent holds its own ed25519 key,
linked to the owner's account under rules the chain checks on every payment.

## How it works

Three roles, three keys:

| Role | Key | What it can do |
| --- | --- | --- |
| Owner | secp256k1 + ML-DSA-87 (hybrid) | Holds the money, links the agent, writes the rules, revokes |
| Agent | ed25519 | Asks the chain to spend from the owner account, only inside the rules |
| Gas wallet | secp256k1 + ML-DSA-87 (hybrid) | Submits agent requests and pays fees; never holds owner funds |

The owner links the agent with one hybrid-signed transaction that sets:

- one permission: `send` QOR only
- a per-payment limit and a daily limit (enforced on chain)
- an expiry (24 hours by default, at most 30 days)

After that, the agent pays invoices with `run`. Each payment memo carries a
SHA-256 hash of the invoice, so every on-chain payment can be matched to
exactly one invoice. A local allowlist gate adds defense in depth, but it is
advisory only: if this process is compromised, the chain still refuses
payments above the limits, after expiry, or after revocation. Revoking the
agent is a single owner transaction, and the `drill` command demonstrates a
compromised agent being refused by the chain.

## Threat model

| Threat | What happens |
| --- | --- |
| Agent process compromised (bug, prompt injection, stolen server) | The attacker gains only the ed25519 agent key. The chain caps losses at the per-payment and daily limits, `send` is the only permission, and the link expires. One owner transaction revokes the key. |
| Classical (secp256k1) owner key stolen | Owner transactions on the native lane require both the classical and the ML-DSA-87 signature, verified by validators. The classical key alone cannot link, re-rule, or revoke. |
| Gas wallet stolen | It holds only fee money. It cannot spend owner funds without a valid agent signature inside the rules. |
| Replay of an agent payment | Each execution carries the authenticator nonce read from the chain; a reused nonce is rejected. |
| Invoice substitution | Payment memos bind the SHA-256 hash of invoice id, recipient, amount, and text, so a swapped invoice does not match the paid hash. |
| Malicious or buggy local policy | The allowlist can only stop payments early. It can never raise a limit: limits live on chain. |

Out of scope: compromise of both owner keys, and mainnet use. This project
runs on the testnet with throwaway keys only.

## Run it

Requirements: Node.js 22 or later. Testnet only; never use a wallet that
holds real funds.

```bash
npm install
node guard.mjs owner-init          # throwaway owner account
node guard.mjs init                # agent key + gas wallet
node guard.mjs whoami              # fund both qor1 addresses from the faucet
node guard.mjs register owner
node guard.mjs register gas
node guard.mjs link 1 3 24         # 1 QOR per payment, 3 QOR per day, 24 h
node guard.mjs rules               # what the chain enforces
node guard.mjs run invoices.json   # pay the demo invoices
node guard.mjs drill               # overspend attempt, refused by the chain
node guard.mjs revoke              # one owner transaction stops the agent
node guard.mjs audit               # balances, PQ key status, rules
```

Keys are stored under `~/.config/qday-guard/` with owner-only permissions and
are never printed or committed. Every action appends a line to
`receipts.jsonl` (git-ignored) with the transaction hash and result.

## Testnet addresses used by this project

- Owner: `qor1rtkqcsjs8sj5n546srnnlclu80266j0dnudaeq`
- Gas wallet: `qor1rmyw599c2n95uxccclundevyfnlu3fphf2tegz`

## Demo evidence

Testnet run on `qorechain-diana`, 1 Dec 2026. Every transaction below was
verified through the public testnet REST API (`api-testnet.qore.host`):
delivered transactions returned code 0, and refused executions returned
code 0 with an `abstractaccount_execution_failed` event naming the reason.
Explorer: https://explore.qore.network

| Step | Transaction | Result |
| --- | --- | --- |
| Register owner ML-DSA-87 key | `2993B94727C8011AE8AD4DC4AE0BF84EE6A28BE61F50A1F0B0EA9D55B49288BE` | code 0 |
| Register gas wallet ML-DSA-87 key | `A74FDA31AF2A88EA8A8BB87A8D78CE8DB0C0297977F21D48E777D0F2C9CE10C4` | code 0 |
| Link agent (send only, 1 QOR per payment, 3 QOR per day, 24 h) | `D3E7AD0CA3E77AC6F2B3EBCB99F32355819DC000BC195CDE40A3FBFFB4BECF85` | code 0, hybrid ML-DSA-87 verified |
| INV-001, 0.4 QOR to the allowlisted recipient | `27C546E922C83A1FA917F30A945955765FAB6D90071FA7F8B31911356325603C` | paid, code 0 |
| INV-002, 5 QOR (above the per-payment limit) | `ADABCCAE565A0FDFD7D22AFAE4637BD16C1BE2DCD640CFEBB809B3FC49C3991B` | refused by the chain: per-tx limit 1000000uqor exceeded |
| INV-003, 0.3 QOR to the allowlisted recipient | `781F1F38802DC5CFAB8D14B23B75835B864372F9F772A90010967122F1F96C7B` | paid, code 0 |
| Drill: compromised agent attempts 50 QOR | `62F377E26AF54D08A3F5C8DD84171222127F27446D80AE2A99E880BF15823FDF` | refused by the chain: per-tx limit exceeded |
| Revoke the agent key (one owner transaction) | `767B7DF11D94A036CE1900EC752FDBD1C629424373E9B327C22C1F1A0E084480` | code 0, hybrid ML-DSA-87 verified |
| Payment attempt after revocation | `5ACD0C28780AB7502B17807FB53BCE35E350940652F93CE3EBF1A04E29A10070` | refused, code 10: linked key is unbound or revoked |

A payment to a non-allowlisted recipient was also refused by the local
allowlist gate before any transaction was sent. After the run the recipient
held exactly 0.7 QOR (INV-001 + INV-003); the refused payments moved no
funds.

## Credits

Built with the QoreChain open-source kits and documentation:
`@qorechain/sdk`, the Build Before Q-Day Workshop 2 guide (agent with
chain-enforced limits), `@cosmjs/stargate`, and `@noble/curves`. QDay Guard
is an original implementation that adds invoice-hash binding, an advisory
allowlist gate, a compromise drill, structured receipts, and an audit view
on top of the workshop's authenticator model.

## Licence

MIT. See `LICENSE`.
