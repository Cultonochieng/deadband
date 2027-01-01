import { expect } from "chai";
import { ethers, network } from "hardhat";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const LOCAL_ACL = "0x50157CFfD6bBFA2DECe204a89ec419c23ef5755D";
const LOCAL_COPROCESSOR = "0xe3a9105a3a932253A70F126eb1E3b589C643dD24";
const LOCAL_KMS = "0x901F8942346f7AB3a01F6D7613119Bca447Bb030";

describe("DeadbandConfidentialUSD & DeadbandStealthVault", function () {
  async function deployFixture() {
    const [owner, sender, relayer, destination, auditor, attacker] = await ethers.getSigners();

    // Install deterministic FHEVM mock bytecode at ZamaConfig local addresses
    const MockFactory = await ethers.getContractFactory("MockFhevmCoprocessor");
    const deployedMock = await MockFactory.deploy();
    await deployedMock.waitForDeployment();
    const runtimeCode = await ethers.provider.getCode(await deployedMock.getAddress());

    await network.provider.send("hardhat_setCode", [LOCAL_COPROCESSOR, runtimeCode]);
    await network.provider.send("hardhat_setCode", [LOCAL_ACL, runtimeCode]);
    await network.provider.send("hardhat_setCode", [LOCAL_KMS, runtimeCode]);

    const coproc = MockFactory.attach(LOCAL_COPROCESSOR);
    const acl = MockFactory.attach(LOCAL_ACL);

    const Token = await ethers.getContractFactory("DeadbandConfidentialUSD");
    const token = await Token.deploy(owner.address);
    await token.waitForDeployment();

    const Vault = await ethers.getContractFactory("DeadbandStealthVault");
    const vault = await Vault.deploy(owner.address, 5_000_000n);
    await vault.waitForDeployment();

    return { owner, sender, relayer, destination, auditor, attacker, token, vault, coproc, acl };
  }

  async function signClaimEip712(
    signer: ethers.Wallet,
    vaultAddress: string,
    tokenAddress: string,
    destination: string,
    feeCapMicro: bigint,
    nonce: bigint,
    deadline: bigint,
    ciphertextTag: string,
  ) {
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const domain = {
      name: "DeadbandStealthVault",
      version: "1",
      chainId,
      verifyingContract: vaultAddress,
    };
    const types = {
      RelayClaim: [
        { name: "token", type: "address" },
        { name: "stealthOwner", type: "address" },
        { name: "destination", type: "address" },
        { name: "feeCapMicro", type: "uint64" },
        { name: "nonce", type: "uint256" },
        { name: "deadline", type: "uint256" },
        { name: "ciphertextTag", type: "bytes32" },
      ],
    };
    const value = {
      token: tokenAddress,
      stealthOwner: signer.address,
      destination,
      feeCapMicro,
      nonce,
      deadline,
      ciphertextTag,
    };
    return signer.signTypedData(domain, types, value);
  }

  it("deploys ERC-7984 token with 6 decimals and Zama protocol chainId", async function () {
    const { token, vault } = await deployFixture();
    expect(await token.name()).to.equal("Deadband Confidential USD");
    expect(await token.symbol()).to.equal("dcUSD");
    expect(await token.decimals()).to.equal(6);
    expect(await token.fhevmProtocolChainId()).to.equal(31337n);
    expect(await vault.EIP5564_SCHEME_ID()).to.equal(1n);
  });

  it("mints confidential balances as non-zero encrypted euint64 handles", async function () {
    const { owner, sender, token, coproc } = await deployFixture();
    await token.connect(owner).mintClear(sender.address, 2_500_000_000n);
    const balHandle = await token.confidentialBalanceOf(sender.address);
    expect(balHandle).to.not.equal(ethers.ZeroHash);
    expect(await coproc.clearValue(balHandle)).to.equal(2_500_000_000n);
  });

  it("restricts mintClear strictly to owner", async function () {
    const { attacker, token } = await deployFixture();
    await expect(token.connect(attacker).mintClear(attacker.address, 100n)).to.be.reverted;
  });

  it("grants and revokes selective auditor read disclosure via Zama ACL", async function () {
    const { owner, sender, auditor, token, acl } = await deployFixture();
    await token.connect(owner).mintClear(sender.address, 1_000_000_000n);
    const balHandle = await token.confidentialBalanceOf(sender.address);

    const latestBlock = await ethers.provider.getBlock("latest");
    const until = BigInt(latestBlock!.timestamp + 3600);
    await expect(token.connect(sender).authorizeAuditorView(auditor.address, until))
      .to.emit(token, "AuditorViewGranted")
      .withArgs(sender.address, auditor.address, until);

    expect(await token.isAuditorAuthorized(sender.address, auditor.address)).to.equal(true);
    expect(await acl.isAllowed(balHandle, auditor.address)).to.equal(true);

    await expect(token.connect(sender).revokeAuditorView(auditor.address))
      .to.emit(token, "AuditorViewRevoked")
      .withArgs(sender.address, auditor.address);
    expect(await token.isAuditorAuthorized(sender.address, auditor.address)).to.equal(false);
  });

  it("rejects invalid auditor addresses and past expiry timestamps", async function () {
    const { sender, auditor, token } = await deployFixture();
    const now = BigInt((await ethers.provider.getBlock("latest"))!.timestamp);
    await expect(token.connect(sender).authorizeAuditorView(ethers.ZeroAddress, now + 600n)).to.be.revertedWithCustomError(
      token,
      "InvalidAuditor",
    );
    await expect(token.connect(sender).authorizeAuditorView(sender.address, now + 600n)).to.be.revertedWithCustomError(
      token,
      "InvalidAuditor",
    );
    await expect(token.connect(sender).authorizeAuditorView(auditor.address, now - 1n)).to.be.revertedWithCustomError(
      token,
      "InvalidExpiry",
    );
  });

  it("deposits confidential ERC-7984 into stealth escrow and emits ERC-5564 announcement with 1-byte view tag", async function () {
    const { owner, sender, token, vault, coproc } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 5_000_000_000n);

    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);

    const ephPub = "0x02" + "ab".repeat(32);
    const viewTag = 0x7f;
    const ctTag = ethers.keccak256(ethers.toUtf8Bytes("stealth-note-1"));
    const extInput = ethers.zeroPadValue(ethers.toBeHex(1_250_000_000n), 32);

    await expect(
      vault
        .connect(sender)
        .depositConfidentialStealth(
          await token.getAddress(),
          stealthWallet.address,
          extInput,
          "0x01",
          ephPub,
          viewTag,
          ctTag,
        ),
    )
      .to.emit(vault, "Announcement")
      .and.to.emit(vault, "ConfidentialStealthDeposit")
      .withArgs(await token.getAddress(), stealthWallet.address, ctTag, viewTag);

    expect(await vault.announcementCount()).to.equal(1n);
    const escHandle = await vault.escrowedConfidentialBalance(await token.getAddress(), stealthWallet.address);
    expect(await coproc.clearValue(escHandle)).to.equal(1_250_000_000n);
  });

  it("rejects malformed ephemeral public key lengths on stealth deposit", async function () {
    const { owner, sender, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 1_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);

    await expect(
      vault
        .connect(sender)
        .depositConfidentialStealth(
          await token.getAddress(),
          stealthWallet.address,
          ethers.zeroPadValue(ethers.toBeHex(500_000n), 32),
          "0x01",
          "0x1234",
          1,
          ethers.ZeroHash,
        ),
    ).to.be.revertedWithCustomError(vault, "InvalidEphemeralKeyLength");
  });

  it("settles gasless EIP-712 claim from a 0.00 BNB stealth wallet and credits relayer micro-fee", async function () {
    const { owner, sender, relayer, destination, token, vault, coproc } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();

    // Prove the stealth recipient has literally 0 wei BNB on-chain
    expect(await ethers.provider.getBalance(stealthWallet.address)).to.equal(0n);

    await token.connect(owner).mintClear(sender.address, 3_000_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);

    const ephPub = "0x03" + "cd".repeat(32);
    const ctTag = ethers.keccak256(ethers.toUtf8Bytes("zero-bnb-claim"));
    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(1_250_000_000n), 32),
        "0x01",
        ephPub,
        0x42,
        ctTag,
      );

    const deadline = BigInt(now + 1800);
    const feeCap = 250_000n;
    const relayerFee = 150_000n;
    const sig = await signClaimEip712(
      stealthWallet,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      feeCap,
      0n,
      deadline,
      ctTag,
    );

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(
          await token.getAddress(),
          stealthWallet.address,
          destination.address,
          feeCap,
          relayerFee,
          deadline,
          ctTag,
          sig,
        ),
    )
      .to.emit(vault, "GaslessStealthClaimed")
      .withArgs(
        await token.getAddress(),
        stealthWallet.address,
        destination.address,
        relayer.address,
        0n,
        ctTag,
      );

    // Still 0.00 BNB on stealth wallet; destination got net payout; relayer got fee
    expect(await ethers.provider.getBalance(stealthWallet.address)).to.equal(0n);
    expect(await vault.nonces(stealthWallet.address)).to.equal(1n);
    const destBal = await token.confidentialBalanceOf(destination.address);
    const relBal = await token.confidentialBalanceOf(relayer.address);
    expect(await coproc.clearValue(destBal)).to.equal(1_250_000_000n - 150_000n);
    expect(await coproc.clearValue(relBal)).to.equal(150_000n);
  });

  it("verifies cross-language Rust/Wasm EIP-5564 + EIP-712 signature directly on EVM", async function () {
    const { owner, sender, relayer, destination, token, vault, coproc } = await deployFixture();
    const wasmBytes = readFileSync(resolve(__dirname, "../../web/public/deadband_crypto.wasm"));
    const { instance } = await WebAssembly.instantiate(new Uint8Array(wasmBytes), {});
    const exp = instance.exports as any;
    const enc = new TextEncoder();
    const dec = new TextDecoder();

    const callWasm = (fn: (p: number, l: number) => number, obj: unknown) => {
      const inp = enc.encode(JSON.stringify(obj));
      const ptr = exp.alloc_buf(inp.length);
      new Uint8Array(exp.memory.buffer, ptr, inp.length).set(inp);
      const outPtr = fn(ptr, inp.length);
      const outLen = exp.last_out_len();
      const raw = new Uint8Array(exp.memory.buffer, outPtr, outLen).slice();
      exp.free_buf(ptr, inp.length);
      exp.free_buf(outPtr, outLen);
      return JSON.parse(dec.decode(raw));
    };

    const sPriv = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const vPriv = "0x2222222222222222222222222222222222222222222222222222222222222222";
    const ephPriv = "0x3333333333333333333333333333333333333333333333333333333333333333";

    const bundle = callWasm(exp.wasm_generate_meta_address, {
      spending_secret_hex: sPriv,
      viewing_secret_hex: vPriv,
    });
    const pay = callWasm(exp.wasm_derive_stealth_payment, {
      meta_address: bundle.meta_address,
      ephemeral_secret_hex: ephPriv,
    });
    const scan = callWasm(exp.wasm_scan_announcement, {
      viewing_secret_hex: vPriv,
      spending_secret_hex: sPriv,
      spending_pub_hex: bundle.spending_pub_hex,
      ephemeral_pub_hex: pay.ephemeral_pub_hex,
      view_tag: pay.view_tag,
      stealth_address: pay.stealth_address,
    });
    expect(scan.matched).to.equal(true);

    // Deposit to the Rust-derived EIP-5564 stealth address
    await token.connect(owner).mintClear(sender.address, 2_000_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);
    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        pay.stealth_address,
        ethers.zeroPadValue(ethers.toBeHex(900_000_000n), 32),
        "0x01",
        pay.ephemeral_pub_hex,
        pay.view_tag,
        pay.shared_secret_hash_hex,
      );

    const deadline = now + 1800;
    const rustSigned = callWasm(exp.wasm_sign_relay_claim, {
      chain_id: 31337,
      verifying_contract: await vault.getAddress(),
      token: await token.getAddress(),
      stealth_owner: pay.stealth_address,
      destination: destination.address,
      fee_cap_micro: 200000,
      nonce: 0,
      deadline,
      ciphertext_tag_hex: pay.shared_secret_hash_hex,
      stealth_priv_hex: scan.stealth_priv_hex,
    });

    // Confirm Rust Wasm EIP-712 digest matches Solidity relayClaimDigest byte-for-byte
    const solDigest = await vault.relayClaimDigest(
      await token.getAddress(),
      pay.stealth_address,
      destination.address,
      200000n,
      0n,
      BigInt(deadline),
      pay.shared_secret_hash_hex,
    );
    expect(rustSigned.digest_hex.toLowerCase()).to.equal(solDigest.toLowerCase());

    await vault
      .connect(relayer)
      .executeGaslessClaim(
        await token.getAddress(),
        pay.stealth_address,
        destination.address,
        200000n,
        50000n,
        BigInt(deadline),
        pay.shared_secret_hash_hex,
        rustSigned.signature_hex,
      );

    const destBal = await token.confidentialBalanceOf(destination.address);
    expect(await coproc.clearValue(destBal)).to.equal(900_000_000n - 50_000n);
  });

  it("rejects replayed EIP-712 claim signatures after nonce increments", async function () {
    const { owner, sender, relayer, destination, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 2_000_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);
    const ctTag = ethers.keccak256(ethers.toUtf8Bytes("replay-test"));

    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(500_000_000n), 32),
        "0x01",
        "0x02" + "11".repeat(32),
        0x11,
        ctTag,
      );

    const deadline = BigInt(now + 1200);
    const sig = await signClaimEip712(
      stealthWallet,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      100_000n,
      0n,
      deadline,
      ctTag,
    );

    await vault
      .connect(relayer)
      .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 100_000n, 0n, deadline, ctTag, sig);

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 100_000n, 0n, deadline, ctTag, sig),
    ).to.be.revertedWithCustomError(vault, "InvalidSignature");
  });

  it("rejects expired deadlines on gasless claims", async function () {
    const { relayer, destination, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    const past = BigInt((await ethers.provider.getBlock("latest"))!.timestamp - 10);
    const sig = await signClaimEip712(
      stealthWallet,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      100_000n,
      0n,
      past,
      ethers.ZeroHash,
    );
    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 100_000n, 0n, past, ethers.ZeroHash, sig),
    ).to.be.revertedWithCustomError(vault, "DeadlineExpired");
  });

  it("rejects relayer fee above user feeCap or protocol max fee", async function () {
    const { relayer, destination, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    const deadline = BigInt((await ethers.provider.getBlock("latest"))!.timestamp + 1000);

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 100_000n, 150_000n, deadline, ethers.ZeroHash, "0x" + "00".repeat(65)),
    ).to.be.revertedWithCustomError(vault, "FeeExceedsCap");

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 9_000_000n, 6_000_000n, deadline, ethers.ZeroHash, "0x" + "00".repeat(65)),
    ).to.be.revertedWithCustomError(vault, "FeeExceedsProtocolMax");
  });

  it("rejects relayer tampering with claim destination address", async function () {
    const { owner, sender, relayer, destination, attacker, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 1_000_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);
    const ctTag = ethers.keccak256(ethers.toUtf8Bytes("tamper-dest"));

    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(400_000_000n), 32),
        "0x01",
        "0x02" + "22".repeat(32),
        0x22,
        ctTag,
      );

    const deadline = BigInt(now + 1000);
    const sig = await signClaimEip712(
      stealthWallet,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      100_000n,
      0n,
      deadline,
      ctTag,
    );

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, attacker.address, 100_000n, 0n, deadline, ctTag, sig),
    ).to.be.revertedWithCustomError(vault, "InvalidSignature");
  });

  it("rejects claim signed by wrong private key", async function () {
    const { owner, sender, relayer, destination, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    const impostor = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 1_000_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);

    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(400_000_000n), 32),
        "0x01",
        "0x02" + "33".repeat(32),
        0x33,
        ethers.ZeroHash,
      );

    const deadline = BigInt(now + 1000);
    const badSig = await signClaimEip712(
      impostor,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      100_000n,
      0n,
      deadline,
      ethers.ZeroHash,
    );

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 100_000n, 0n, deadline, ethers.ZeroHash, badSig),
    ).to.be.revertedWithCustomError(vault, "InvalidSignature");
  });

  it("aggregates multiple stealth deposits to the same stealth address homomorphically", async function () {
    const { owner, sender, token, vault, coproc } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 5_000_000_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);

    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(300_000_000n), 32),
        "0x01",
        "0x02" + "44".repeat(32),
        0x44,
        ethers.ZeroHash,
      );
    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(700_000_000n), 32),
        "0x01",
        "0x02" + "55".repeat(32),
        0x55,
        ethers.ZeroHash,
      );

    const esc = await vault.escrowedConfidentialBalance(await token.getAddress(), stealthWallet.address);
    expect(await coproc.clearValue(esc)).to.equal(1_000_000_000n);
    expect(await vault.announcementCount()).to.equal(2n);
  });

  it("halts deposits and claims when owner pauses vault and resumes on unpause", async function () {
    const { owner, sender, relayer, destination, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await vault.connect(owner).setPaused(true);

    await expect(
      vault
        .connect(sender)
        .depositConfidentialStealth(
          await token.getAddress(),
          stealthWallet.address,
          ethers.zeroPadValue(ethers.toBeHex(100n), 32),
          "0x01",
          "0x02" + "66".repeat(32),
          0x66,
          ethers.ZeroHash,
        ),
    ).to.be.revertedWithCustomError(vault, "VaultPaused");

    const deadline = BigInt((await ethers.provider.getBlock("latest"))!.timestamp + 1000);
    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 0n, 0n, deadline, ethers.ZeroHash, "0x" + "00".repeat(65)),
    ).to.be.revertedWithCustomError(vault, "VaultPaused");

    await vault.connect(owner).setPaused(false);
    expect(await vault.paused()).to.equal(false);
  });

  it("blocks zero-address token or destination parameters", async function () {
    const { sender, relayer, destination, token, vault } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    const deadline = BigInt((await ethers.provider.getBlock("latest"))!.timestamp + 1000);

    await expect(
      vault
        .connect(sender)
        .depositConfidentialStealth(
          ethers.ZeroAddress,
          stealthWallet.address,
          ethers.ZeroHash,
          "0x01",
          "0x02" + "77".repeat(32),
          0x77,
          ethers.ZeroHash,
        ),
    ).to.be.revertedWithCustomError(vault, "InvalidAddress");

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(await token.getAddress(), stealthWallet.address, ethers.ZeroAddress, 0n, 0n, deadline, ethers.ZeroHash, "0x" + "00".repeat(65)),
    ).to.be.revertedWithCustomError(vault, "InvalidAddress");
  });

  it("handles branchless FHE fee safety when relayerFee exceeds small escrow without reverting", async function () {
    const { owner, sender, relayer, destination, token, vault, coproc } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 100_000n);
    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);

    await vault
      .connect(sender)
      .depositConfidentialStealth(
        await token.getAddress(),
        stealthWallet.address,
        ethers.zeroPadValue(ethers.toBeHex(50_000n), 32),
        "0x01",
        "0x02" + "88".repeat(32),
        0x88,
        ethers.ZeroHash,
      );

    const deadline = BigInt(now + 1000);
    const sig = await signClaimEip712(
      stealthWallet,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      200_000n,
      0n,
      deadline,
      ethers.ZeroHash,
    );

    // Relayer asks for 100_000 > 50_000 escrow: branchless FHE select sets actualFee = 0, full 50_000 goes to destination
    await vault
      .connect(relayer)
      .executeGaslessClaim(await token.getAddress(), stealthWallet.address, destination.address, 200_000n, 100_000n, deadline, ethers.ZeroHash, sig);

    const destBal = await token.confidentialBalanceOf(destination.address);
    const relBal = await token.confidentialBalanceOf(relayer.address);
    expect(await coproc.clearValue(destBal)).to.equal(50_000n);
    expect(await coproc.clearValue(relBal)).to.equal(0n);
  });

  it("supports depositConfidentialHandle when sender grants Zama ACL access to vault", async function () {
    const { owner, sender, token, vault, coproc, acl } = await deployFixture();
    const stealthWallet = ethers.Wallet.createRandom();
    await token.connect(owner).mintClear(sender.address, 1_500_000_000n);
    const balHandle = await token.confidentialBalanceOf(sender.address);

    const now = (await ethers.provider.getBlock("latest"))!.timestamp;
    await token.connect(sender).setOperator(await vault.getAddress(), now + 3600);
    await acl.connect(sender).allow(balHandle, await vault.getAddress());
    const ctTag = ethers.keccak256(ethers.toUtf8Bytes("handle-deposit"));

    await expect(
      vault
        .connect(sender)
        .depositConfidentialHandle(
          await token.getAddress(),
          stealthWallet.address,
          balHandle,
          "0x02" + "99".repeat(32),
          0x99,
          ctTag,
        ),
    )
      .to.emit(vault, "Announcement")
      .and.to.emit(vault, "ConfidentialStealthDeposit")
      .withArgs(await token.getAddress(), stealthWallet.address, ctTag, 0x99);

    const esc = await vault.escrowedConfidentialBalance(await token.getAddress(), stealthWallet.address);
    expect(await coproc.clearValue(esc)).to.equal(1_500_000_000n);
  });

  it("reverts with EmptyStealthEscrow when claiming from a stealth address with zero deposits", async function () {
    const { relayer, destination, token, vault } = await deployFixture();
    const emptyStealth = ethers.Wallet.createRandom();
    const deadline = BigInt((await ethers.provider.getBlock("latest"))!.timestamp + 1200);
    const sig = await signClaimEip712(
      emptyStealth,
      await vault.getAddress(),
      await token.getAddress(),
      destination.address,
      0n,
      0n,
      deadline,
      ethers.ZeroHash,
    );

    await expect(
      vault
        .connect(relayer)
        .executeGaslessClaim(
          await token.getAddress(),
          emptyStealth.address,
          destination.address,
          0n,
          0n,
          deadline,
          ethers.ZeroHash,
          sig,
        ),
    ).to.be.revertedWithCustomError(vault, "EmptyStealthEscrow");
  });

  it("allows only owner to update maxProtocolFeeMicro and rejects non-owner", async function () {
    const { owner, attacker, vault } = await deployFixture();
    await expect(vault.connect(owner).setMaxProtocolFeeMicro(2_000_000n))
      .to.emit(vault, "MaxFeeUpdated")
      .withArgs(2_000_000n);
    expect(await vault.maxProtocolFeeMicro()).to.equal(2_000_000n);
    await expect(vault.connect(attacker).setMaxProtocolFeeMicro(1n)).to.be.reverted;
  });
});
