/**
 * Core Type Definitions for bittensor-subnet-inference-client
 * Compatible with KiteAI x402 Protocol Specifications (eip155:2368)
 */

export interface X402PaymentRequirement {
  scheme: "x402";
  network: "kite-testnet" | "kite-mainnet";
  chainId: number; // 2368 for Kite Testnet
  payee: string;
  amount: bigint;
  tokenAddress: string;
  nonce: string;
  expiry: number;
}

export interface X402Receipt {
  receiptId: string;
  payer: string;
  payee: string;
  amount: bigint;
  signature: string;
  timestamp: number;
  blockNumber?: number;
}

export interface AgentConfig {
  agentId: string;
  accountAddress: string;
  rpcEndpoint: string;
  settlementThreshold: bigint;
  timeoutMs: number;
}

export interface ExecutionRecord {
  id: string;
  status: "PENDING" | "VERIFIED" | "FAILED";
  timestamp: number;
  payloadDigest: string;
  receipt?: X402Receipt;
}

const VALID_NETWORKS: ReadonlyArray<X402PaymentRequirement["network"]> = [
  "kite-testnet",
  "kite-mainnet",
];

/**
 * Runtime boundary check for an untrusted X402 payment requirement payload.
 * Returns false instead of throwing so callers can reject malformed input.
 */
export function isValidX402PaymentRequirement(
  value: unknown,
  nowMs: number = Date.now()
): value is X402PaymentRequirement {
  if (typeof value !== "object" || value === null) {
    return false;
  }

  const candidate = value as Record<string, unknown>;

  if (candidate.scheme !== "x402") {
    return false;
  }

  if (
    typeof candidate.network !== "string" ||
    !VALID_NETWORKS.includes(candidate.network as X402PaymentRequirement["network"])
  ) {
    return false;
  }

  if (
    typeof candidate.chainId !== "number" ||
    !Number.isInteger(candidate.chainId) ||
    candidate.chainId <= 0
  ) {
    return false;
  }

  if (
    typeof candidate.payee !== "string" ||
    candidate.payee.trim().length === 0 ||
    typeof candidate.tokenAddress !== "string" ||
    candidate.tokenAddress.trim().length === 0 ||
    typeof candidate.nonce !== "string" ||
    candidate.nonce.trim().length === 0
  ) {
    return false;
  }

  if (typeof candidate.amount !== "bigint" || candidate.amount <= 0n) {
    return false;
  }

  if (
    typeof candidate.expiry !== "number" ||
    !Number.isFinite(candidate.expiry) ||
    candidate.expiry <= nowMs
  ) {
    return false;
  }

  return true;
}

/**
 * Runtime boundary check for an untrusted X402 receipt payload.
 * Returns false instead of throwing so callers can reject malformed input.
 */
export function isValidX402Receipt(value: unknown): value is X402Receipt {
  if (typeof value !== "object" || value === null) {
    return false;
  }

  const candidate = value as Record<string, unknown>;

  if (
    typeof candidate.receiptId !== "string" ||
    candidate.receiptId.trim().length === 0 ||
    typeof candidate.payer !== "string" ||
    candidate.payer.trim().length === 0 ||
    typeof candidate.payee !== "string" ||
    candidate.payee.trim().length === 0 ||
    typeof candidate.signature !== "string" ||
    candidate.signature.trim().length === 0
  ) {
    return false;
  }

  if (typeof candidate.amount !== "bigint" || candidate.amount <= 0n) {
    return false;
  }

  if (
    typeof candidate.timestamp !== "number" ||
    !Number.isFinite(candidate.timestamp) ||
    candidate.timestamp <= 0
  ) {
    return false;
  }

  if (
    candidate.blockNumber !== undefined &&
    (typeof candidate.blockNumber !== "number" ||
      !Number.isInteger(candidate.blockNumber) ||
      candidate.blockNumber < 0)
  ) {
    return false;
  }

  return true;
}
