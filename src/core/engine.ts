import crypto from "crypto";
import { AgentConfig, ExecutionRecord, X402Receipt } from "../types";
import { X402PaymentHandler } from "../x402/client";

/**
 * BittensorSubnetInferenceClient
 * Decentralized AI Subnet Inference Scoring & Validator Telemetry Client.
 *
 * Tracks inference operation records in memory and computes a SHA-256 digest
 * of each payload for later verification. Records are marked `VERIFIED` when
 * a valid x402 receipt is supplied, otherwise `PENDING`.
 */
export class BittensorSubnetInferenceClient {
  private readonly config: AgentConfig;
  private readonly records: Map<string, ExecutionRecord> = new Map();
  private readonly paymentHandler: X402PaymentHandler;

  /**
   * Creates a new client bound to the given agent configuration.
   *
   * @param config - Agent configuration, including the agent ID and account address.
   * @param privateKey - Private key used by the x402 payment handler.
   */
  constructor(config: AgentConfig, privateKey: string) {
    this.config = config;
    this.paymentHandler = new X402PaymentHandler(privateKey, config.accountAddress);
  }

  /**
   * Logs client initialization details for the configured agent.
   */
  public initialize(): void {
    console.log(`[BittensorSubnetInferenceClient] Initialized for agent ${this.config.agentId} on Kite Network (chainId: 2368)`);
  }

  /**
   * Processes an inference operation payload and stores an execution record.
   *
   * Generates a unique operation ID, computes a SHA-256 digest of the
   * serialized payload, and records the operation as `VERIFIED` if a receipt
   * is provided, or `PENDING` otherwise.
   *
   * @param payload - Arbitrary operation payload to hash and record.
   * @param receipt - Optional x402 receipt proving payment/verification.
   * @returns The newly created execution record.
   */
  public processOperation(payload: Record<string, unknown>, receipt?: X402Receipt): ExecutionRecord {
    const id = `op_${crypto.randomBytes(8).toString("hex")}`;
    const payloadStr = JSON.stringify(payload);
    const digest = crypto.createHash("sha256").update(payloadStr).digest("hex");

    const record: ExecutionRecord = {
      id,
      status: receipt ? "VERIFIED" : "PENDING",
      timestamp: Date.now(),
      payloadDigest: digest,
      receipt,
    };

    this.records.set(id, record);
    return record;
  }

  /**
   * Looks up a previously stored execution record by its operation ID.
   *
   * @param id - Operation ID returned by {@link processOperation}.
   * @returns The matching record, or `undefined` if none exists.
   */
  public getRecord(id: string): ExecutionRecord | undefined {
    return this.records.get(id);
  }

  /**
   * Returns aggregate telemetry counts across all stored execution records.
   *
   * @returns Total number of records and how many are marked `VERIFIED`.
   */
  public getStats(): { totalRecords: number; verifiedCount: number } {
    let verified = 0;
    for (const rec of this.records.values()) {
      if (rec.status === "VERIFIED") verified++;
    }
    return { totalRecords: this.records.size, verifiedCount: verified };
  }
}
