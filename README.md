# Hardnessmarket

Hardnessmarket is a prediction market on a simple question: **will anyone break a widely used type of cryptography before a deadline?**

Much of today’s digital security, including Bitcoin and Ethereum wallets, web logins and digital signatures, relies on elliptic curves. Their security assumes one puzzle is practically impossible: given a public key, find the private key behind it. If someone can solve it—for example with a powerful quantum computer or a new mathematical attack—that kind of cryptography is broken.

Unlike most prediction markets, Hardnessmarket has no oracle, committee or vote deciding what happened. The answer is a mathematical proof that the contract checks itself, so anyone can verify the outcome and no one has to be trusted to report it.

**How it works, in plain terms**

1. **The market publishes a puzzle nobody knows the answer to.** It generates a public key from recent Ethereum data, so no one, including the market’s creator, knows its private key.
2. **People bet YES or NO.** YES pays out if the cryptography is shown to be broken in time; NO pays out if it isn’t. Each winning share pays 1 USDC, so the price reflects the market’s estimated chance of a break.
3. **A break is proven, not claimed.** YES wins if someone proves they solved this market’s puzzle, or a public puzzle for the same kind of curve, such as one posted on social media.
4. **The result is automatic.** YES pays out as soon as either proof is accepted on Ethereum by the deadline. If neither proof is accepted in time, NO pays out as soon as the deadline passes.

Six types of elliptic curve are supported: secp256k1 (Bitcoin and Ethereum), NIST P-256 (common in web security and passkeys), BLS12-381 G1 and G2, BN254 G1 and edwards25519. There is no cash bounty for a breaker; a breaker can profit only by holding YES. Several markets with different deadlines can share one puzzle.

> **Not audited.** The system has not been independently audited.

## Repository layout

| Path                            | Contents                                                                    |
| ------------------------------- | --------------------------------------------------------------------------- |
| `src/HardnessMarket.sol`        | Market, Uniswap v4 hook, swaps and direct challenge proofs                  |
| `src/Curves.sol`, `src/curves/` | Challenge derivation and scalar checks for each supported curve             |
| `src/PublicBreakRegistry.sol`   | Permissionless public proof verification and first-seen timestamps by group |
| `src/Chains.sol`                | USDC and Uniswap v4 PoolManager addresses for mainnet and Sepolia           |
| `src/Assets.sol`                | `Share` (YES/NO tokens)                                                     |
| `test/`                         | Foundry tests                                                               |

## Build and test

Install [Foundry](https://getfoundry.sh), then run:

```sh
npm ci --ignore-scripts
forge test
```

- **Dependencies:** the lockfile pins OpenZeppelin Contracts 5.6.1 and Uniswap v4-core 1.0.2.
- **Compiler:** Solidity 0.8.26, targeting the Osaka hard fork, where EIP-2537 prices BLS12-381 operations.
- **Integration tests** use the real Uniswap v4 core implementation and a six-decimal USDC stand-in.
- **Challenge proof tests** use a test market with a known solution and check that real market challenges reject that scalar. Settlement tests cover deadlines, linked markets and the public-break registry.

## Supported curves

| Id  | Curve                            |
| --- | -------------------------------- |
| 0   | secp256k1                        |
| 1   | NIST P-256                       |
| 2   | BLS12-381 G1                     |
| 3   | BN254 G1 (also called alt_bn128) |
| 4   | edwards25519                     |
| 5   | BLS12-381 G2                     |

### How the challenge is derived

The constructor reads the oldest available block hash (`blockhash(block.number - 256)`) and hashes it with the market address and curve id:

```solidity
keccak256(abi.encode("challenge", market, curve, blockhash))
```

Including the address and curve id means two markets created in the same block never share a challenge. That 32-byte hash, followed by a 32-byte big-endian counter starting at zero, is mapped to a curve point with [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380) `hash_to_curve`. It uses each curve's random-oracle (`_RO_`) suite, with the domain separation tag `HARDNESSMARKET_` followed by the suite ID:

| Curve        | Suite                               | Map                                                           |
| ------------ | ----------------------------------- | ------------------------------------------------------------- |
| secp256k1    | `secp256k1_XMD:SHA-256_SSWU_RO_`    | Simplified SWU on a 3-isogenous curve, then the isogeny       |
| P-256        | `P256_XMD:SHA-256_SSWU_RO_`         | Simplified SWU, Z = -10                                       |
| BLS12-381 G1 | `BLS12381G1_XMD:SHA-256_SSWU_RO_`   | EIP-2537 `MAP_FP_TO_G1` (SSWU, 11-isogeny, cofactor clearing) |
| BN254 G1     | `BN254G1_XMD:SHA-256_SVDW_RO_`      | Shallue-van de Woestijne, Z = 1                               |
| BLS12-381 G2 | `BLS12381G2_XMD:SHA-256_SSWU_RO_`   | EIP-2537 `MAP_FP2_TO_G2` (SSWU, 3-isogeny, cofactor clearing) |
| edwards25519 | `edwards25519_XMD:SHA-512_ELL2_RO_` | Elligator 2 on curve25519, the RFC 7748 map, then ×8          |

RFC 9380 defines every suite except BN254. The BN254 suite is built by the rules in RFC 9380 section 8.9 and matches gnark-crypto. edwards25519 needs SHA-512, which has no EVM precompile, so the contract computes it in Solidity. That makes edwards25519 the most expensive curve to derive, at roughly 0.6M gas.

The counter only advances if the hash lands on the identity point, which has negligible probability. Every challenge lies in the prime-order group. `test/generate_challenge_vectors.py` reproduces the challenges off-chain and checks itself against the published test vectors first.

#### Verify a challenge yourself

You do not need to trust this repository's code to check that a challenge is honest. Any mainstream RFC 9380 library gives the same point from three inputs:

- **message:** the 32-byte challenge hash above, followed by 32 zero bytes (the counter, which is zero in practice), 64 bytes in total.
- **DST:** `HARDNESSMARKET_` followed by the suite ID from the table, for example `HARDNESSMARKET_secp256k1_XMD:SHA-256_SSWU_RO_`.
- **function:** the library's `hash_to_curve` (random-oracle variant), not `encode_to_curve`.

For example, with [`@noble/curves`](https://github.com/paulmillr/noble-curves) v1:

```js
import { hashToCurve } from "@noble/curves/secp256k1"; // also p256, ed25519; BLS12-381: bls12_381.G1.hashToCurve / bls12_381.G2.hashToCurve

const msg = new Uint8Array(64);
msg.set(challengeHash, 0); // 32 bytes; the last 32 bytes stay zero
const point = hashToCurve(msg, {
    DST: "HARDNESSMARKET_secp256k1_XMD:SHA-256_SSWU_RO_",
}).toAffine();
// point.x and point.y equal the market's challengeX and challengeY
```

For BN254, use gnark-crypto's `bn254.HashToG1(msg, []byte("HARDNESSMARKET_BN254G1_XMD:SHA-256_SVDW_RO_"))`.

The challenges in `test/ChallengeVectors.t.sol` were cross-checked this way: `@noble/curves` reproduces all of them for secp256k1, P-256, edwards25519, BLS12-381 G1 and G2, and gnark-crypto reproduces the BN254 ones.

The contract stores each coordinate as two words, so read the coordinates as `challengeXHi << 256 | challengeX` and `challengeYHi << 256 | challengeY`. The high words are zero when the coordinate fits in one word.

BLS12-381 G2 coordinates live in Fp2, so each is `real + imaginary·i`. The real parts use the fields above; the imaginary parts are `challengeXImHi << 256 | challengeXIm` and `challengeYImHi << 256 | challengeYIm`, which are zero for every other curve. `challengePoint()` returns all eight words at once. In `@noble/curves`, `x.c0`/`x.c1` are the real/imaginary parts.

## Deploying a market

### 1. Choose the network and deploy the registry

Run from the repository root after installing dependencies with `npm ci --ignore-scripts`. Use [Foundry](https://getfoundry.sh/) with Osaka support and an encrypted keystore account or hardware wallet for signing. Set `DEPLOYER` to the signer's address. Choose the chain and matching RPC:

```sh
# Sepolia
CHAIN_ID=11155111
RPC_URL="$SEPOLIA_RPC_URL"

# For mainnet, use these two assignments instead:
# CHAIN_ID=1
# RPC_URL="$MAINNET_RPC_URL"
```

Deploy `PublicBreakRegistry` only once per network and reuse it for independent and linked markets. Skip this step if you already have the registry address. Simulate before broadcasting:

```sh
forge script script/Deploy.s.sol:DeployRegistry --sig 'run(uint256)' "$CHAIN_ID" \
  --rpc-url "$RPC_URL" --sender "$DEPLOYER"
```

To send the transaction, repeat with `--broadcast --account "$FOUNDRY_ACCOUNT"` (or `--broadcast --ledger` for a Ledger). Wait for confirmation, then set `REGISTRY` to the confirmed address, not a dry-run prediction. The market script checks that the registry bytecode matches the local build. Publish and verify the registry source so traders can check it too. Breaks recorded on a different registry or chain do not count.

### 2. Deploy a market

Set `DEADLINE` to a future Unix timestamp in seconds, `CURVE_ID` to a curve from the table above, and `PRICE_MICROS` to the opening USDC price per YES in millionths (e.g. `10000` for `0.01` USDC). The script accepts `1` through `999999`. Pass the zero address as `ANCHOR` for a new challenge, or the existing anchor address for a [linked market](#linked-markets). A linked market must use the anchor's registry.

```sh
forge script script/Deploy.s.sol:DeployMarket \
  --sig 'run(uint256,uint64,uint8,uint24,address,address,uint256)' \
  "$CHAIN_ID" "$DEADLINE" "$CURVE_ID" "$PRICE_MICROS" "$REGISTRY" "$ANCHOR" 0 \
  --rpc-url "$RPC_URL" --sender "$DEPLOYER"
```

The script rejects a chain ID mismatch, checks the chain's USDC, Uniswap v4 PoolManager and canonical CREATE2 factory, and mines an address whose low 14 bits are `0x2a80` and whose predicted YES token sorts before USDC. That makes the starting ratio USDC per YES, encoded as `floor(2^96 × sqrt(PRICE_MICROS / 1_000_000))`. The pool is initialized in the same transaction as deployment. The script prints the market and token addresses, pool ID, encoded opening price and CREATE2 salt. If the predicted market is already deployed, use that deployment or intentionally choose a different salt start (the last argument).

After reviewing the simulation, repeat with the same arguments and signing flags used for the registry broadcast. Check the transaction receipt and verify the deployed contracts before publishing the market addresses. The opening-price check is a deployment guard, not a cap on subsequent trades.

### 3. Verify the deployed contracts on Etherscan

To deploy and verify in one step, set `ETHERSCAN_API_KEY` privately in your terminal and append `--verify --verifier etherscan` to each **broadcast** invocation of `forge script` above. Do not add `--verify` to a dry run: it can broadcast transactions even without an explicit `--broadcast` flag.

Forge submits verification after the receipts are available. `DeployRegistry` verifies the registry; `DeployMarket` verifies the CREATE2 market and the YES and NO tokens created by its constructor. If you reuse a registry, it won't be verified again by the market script. For contracts already deployed, use `forge verify-contract` instead of sending another deployment transaction.

### 4. Seed liquidity

Anyone can provide liquidity while trading is open:

1. If you need YES, call `split` to turn USDC into equal amounts of YES and NO.
2. Approve the market to spend your YES and USDC.
3. Call `liquidity(lower, upper, change, minDelta0, minDelta1)` with a positive `change` for each tick range you want to fund. The signed limits are in pool token order: negative for a maximum payment, positive for a minimum receipt.

Each provider owns a separate position per tick range, even when multiple providers choose the same range. To withdraw some or all of your position, call the same function with a negative `change`. You can withdraw at any time, before or after settlement, and the pool sends the YES and USDC proceeds directly to you. The pool charges no LP fee, and no liquidity is locked or guaranteed to remain available.

## Trading

Approve the market to spend the input token, then call `swap(Side side, uint128 amount, uint128 minOutput, address recipient)`. The swap is plaintext: the caller supplies the input and `recipient` receives the output in the same transaction. There is no trade commitment, reveal, decay or refund step. A partial fill or missed `minOutput` reverts the entire transaction, including the input transfer.

All four sides use the same YES/USDC pool. Amounts are in six-decimal token base units.

| Side      | You send | What happens                                     | `minOutput` is the minimum…            |
| --------- | -------- | ------------------------------------------------ | -------------------------------------- |
| `BuyYes`  | USDC     | Buys YES with the input                          | YES received                           |
| `SellYes` | YES      | Sells the YES                                    | USDC received                          |
| `BuyNo`   | USDC     | Splits the input into pairs, keeps NO, sells YES | USDC rebate (on top of the NO shares)  |
| `SellNo`  | NO       | Buys matching YES and merges the pairs           | USDC received after paying for the YES |

YES and NO are ordinary ERC-20 tokens and can also trade on other venues.

## Breaking a market's challenge

Anyone who knows the scalar can call `submitProof(scalar)` on the market’s `anchor()` address. For an independent market, that is the market itself. The anchor checks the scalar against the challenge point, records the first valid submission’s block timestamp in `challengeSolvedAt()`, and emits `ChallengeSolved` with the timestamp and scalar. One submission is enough for all markets sharing that challenge. There is no deposit or separate reveal.

The transaction exposes the scalar. If you intend to buy YES, confirm the trade before disclosing the solution. The protocol pays no bounty and does not attribute discovery to the submitter.

## Publishing a public break

Anyone can call `PublicBreakRegistry.submit(curve, message, dst, scalar)`. The registry hashes the exact raw `message` bytes under the supplied nonempty domain separation tag (`dst`), with no market prefix or counter. The `curve` fixes the suite in the table above and the standard generator. The registry rejects the identity and checks that the scalar times that generator equals the hash output. No point, commitment, registry approval, or preannounced transcript is needed. Because the registry derives the point itself, nobody can pass off a point whose private key they generated in advance.

For example, a published P-256 challenge uses the message `p-256 is broken` and the DST `ECDLP-PROOF-V01-with-P256_XMD:SHA-256_SSWU_RO_`. Anyone who finds its scalar can call `submit(Curves.Id.P256, "p-256 is broken", "ECDLP-PROOF-V01-with-P256_XMD:SHA-256_SSWU_RO_", scalar)`.

The first accepted submission for each group permanently sets `firstBreakAt(curve)` and emits `PublicBreakRecorded` with the transcript and scalar. It proves the discrete log of one hash output, not that the attack works on every point. A paper or tweet doesn’t settle anything until someone submits the proof on-chain. BLS12-381 G1 and G2 are separate groups.

## Resolution timeline

**YES** wins as soon as either proof is accepted at or before the market’s `deadline`: a solution recorded by its anchor, or a public break for its group recorded by its registry. The order in which the two breaks were discovered does not matter. Only the block timestamps of successful on-chain submissions count. Trading closes and YES redemption opens immediately, with no separate settlement call.

**NO** wins as soon as the block timestamp is greater than `deadline` if neither proof was accepted in time. A proof accepted later cannot change that result, but it can still settle a market with a later deadline. Read `resolved()` to check finality and `yesWins()` to distinguish YES from NO once final.

| Outcome | Redeem with `redeem(amount)`                |
| ------- | ------------------------------------------- |
| YES     | 1 YES → 1 USDC                              |
| NO      | 1 NO → 1 USDC                               |
| Either  | `merge`: 1 YES + 1 NO → 1 USDC, at any time |

## Linked markets

To offer the same unsolved challenge with a different deadline, deploy a new market with the original market as `anchor` and use the same curve and registry. The new market copies the anchor’s challenge point and seed. It reads the anchor’s solution timestamp but applies its own deadline. The anchor can still record a solution after its own deadline, since a linked market can expire later.

Verify the anchor’s runtime bytecode before trading. The constructor checks the values the anchor reports, not that its code is `HardnessMarket`.

## Protocol fees

The official pool charges zero LP fee. If Uniswap governance enables a protocol fee in a direction, swaps in that direction revert rather than pay it. `BuyYes` and `SellNo` share one direction; `SellYes` and `BuyNo` share the other. The opposite direction still works if its fee is zero. Fees do not change proof verification, share payouts or LP withdrawal rights.

## Trust assumptions and limitations

- **Public-break scope.** The registry only accepts valid discrete logs of outputs from its supported hash-to-curve suites. A paper or off-chain disclosure does not count on its own. Verify that the market uses the intended `PublicBreakRegistry` bytecode.
- **Builder ordering.** Pending proof transactions can expose the scalar before inclusion. Others can copy it or trade before the proof lands. A swap ordered after a qualifying proof reverts. `minOutput` bounds execution price, not inclusion or priority.
- **Chain assumptions.** Settlement uses accepted proofs on the canonical Ethereum chain and assumes Ethereum stays live and USDC stays transferable.
- **No audit.** The system has not been independently audited.
