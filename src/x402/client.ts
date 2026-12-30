import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

/**
 * Handles x402 payment challenges and receipt generation for a single account.
 *
 * The handler parses `WWW-Authenticate` challenges returned by HTTP 402
 * responses, builds HMAC-signed receipts, and performs lightweight receipt
 * verification on the payee side.
 */
export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  /**
   * @param privateKey Secret used as the HMAC key when signing receipts.
   * @param accountAddress Payer address embedded in generated receipts.
   */
  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse a single `key=value` challenge segment, returning null when the
   * segment is malformed or has an empty value.
   *
   * Surrounding whitespace and optional double quotes around the value are
   * stripped before validation.
   */
  private parseKeyValue(part: string): { key: string; val: string } | null {
    if (!part.includes("=")) return null;
    const [key, val] = part.split("=").map((v) => v.trim().replace(/^"|"$/g, ""));
    if (!key || val === undefined || val === "") return null;
    return { key, val };
  }

  /**
   * Parse a `WWW-Authenticate` header from an HTTP 402 Payment Required response.
   *
   * Recognized keys are `payee`, `amount`, `token`, `nonce`, and `expiry`.
   * Unknown keys are ignored, and malformed numeric values (e.g. a non-integer
   * `amount` or non-numeric `expiry`) are skipped rather than throwing.
   *
   * Edge case: an empty or malformed header returns the default scheme/chain/network
   * with no payee/amount/expiry populated rather than throwing.
   *
   * @param headerValue Raw value of the `WWW-Authenticate` header.
   * @returns The parsed payment requirement, with defaults applied for missing fields.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    const parts = headerValue.split(",").map((s) => s.trim());
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const parsed = this.parseKeyValue(part);
      if (!parsed) continue;
      const { key, val } = parsed;
      if (key === "payee") result.payee = val;
      if (key === "amount") {
        // Guard against malformed numeric values (e.g. non-integer or empty) instead of throwing.
        try {
          result.amount = BigInt(val);
        } catch {
          continue;
        }
      }
      if (key === "token") result.tokenAddress = val;
      if (key === "nonce") result.nonce = val;
      if (key === "expiry") {
        const parsedExpiry = parseInt(val, 10);
        if (!Number.isNaN(parsedExpiry)) result.expiry = parsedExpiry;
      }
    }

    return result as X402PaymentRequirement;
  }

  /**
   * Generates a signed cryptographic receipt satisfying the x402 challenge.
   *
   * The signature is an HMAC-SHA256 over
   * `receiptId:accountAddress:payee:amount:nonce:timestamp`, keyed by the
   * handler's private key.
   *
   * @param req Payment requirement produced by {@link parseChallenge}.
   * @returns A receipt carrying the generated id, payer, payee, amount, signature, and timestamp.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verifies receipt authenticity on the payee side.
   *
   * Checks that the receipt's payee matches the requirement (case-insensitive),
   * that the paid amount covers the required amount, that the requirement has
   * not expired, and that a non-empty signature is present. Note that this does
   * not recompute the HMAC; full signature validation is the caller's responsibility.
   *
   * @param receipt Receipt to validate.
   * @param req Requirement the receipt is expected to satisfy.
   * @returns `true` when the receipt passes all checks, otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    // Guard against missing or malformed fields before dereferencing them.
    if (typeof receipt.payee !== "string" || typeof req.payee !== "string") return false;
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (receipt.amount === undefined || req.amount === undefined) return false;
    if (receipt.amount < req.amount) return false;
    if (typeof req.expiry !== "number" || !Number.isFinite(req.expiry)) return false;
    if (Date.now() > req.expiry) return false;
    // Edge case: a non-string signature (e.g. object or number) must fail rather than be coerced.
    if (typeof receipt.signature !== "string") return false;
    return receipt.signature.length > 0;
  }
}
