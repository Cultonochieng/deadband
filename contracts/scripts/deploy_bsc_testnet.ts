import { ethers } from "hardhat";

async function main() {
  const [deployer] = await ethers.getSigners();
  const network = await ethers.provider.getNetwork();
  console.log(`Deploying Deadband on chainId=${network.chainId} from ${deployer.address}`);

  const Token = await ethers.getContractFactory("DeadbandConfidentialUSD");
  const token = await Token.deploy(deployer.address);
  await token.waitForDeployment();
  const tokenAddr = await token.getAddress();

  const Vault = await ethers.getContractFactory("DeadbandStealthVault");
  // Max protocol relayer fee: 5.00 dcUSD (5_000_000 micro units)
  const vault = await Vault.deploy(deployer.address, 5_000_000n);
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();

  console.log("DeadbandConfidentialUSD (ERC-7984):", tokenAddr);
  console.log("DeadbandStealthVault (EIP-5564 + EIP-712):", vaultAddr);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
