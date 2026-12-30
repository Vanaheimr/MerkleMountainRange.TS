import { NotSupportedError } from "../core/store.js";
import type { LocalVerifier } from "./localSigner.js";
import { Rfc3161TimestampClient } from "./rfc3161.js";
import type { HashAlgorithmName } from "./signatureAlgorithm.js";
import type { SignedSnapshot } from "./signedSnapshot.js";
import {
  type ParsedX509Certificate,
  parseX509Certificate,
  validateCertificateChain,
  verifySignatureWithSpki,
} from "./x509.js";

export interface VerifyOptions {
  tsaHashAlgorithm?: HashAlgorithmName | null;
  tsaTrustAnchors?: ParsedX509Certificate[] | null;
  tsaExtraCandidates?: ParsedX509Certificate[] | null;
  checkTsaRevocation?: boolean;
  signerTrustAnchors?: ParsedX509Certificate[] | null;
  signerExtraCandidates?: ParsedX509Certificate[] | null;
  checkSignerRevocation?: boolean;
}

export interface VerificationResult {
  readonly localSignatureValid: boolean;
  readonly rfc3161TokenPresent: boolean;
  readonly rfc3161TokenValid: boolean;
  readonly rfc3161Timestamp: Date | null;
  readonly rfc3161Signer: ParsedX509Certificate | null;
  readonly signerCertificatePresent: boolean;
  readonly signerCertificateValidAtSignTime: boolean;
  readonly signerCertificateTrusted: boolean;
  readonly signerCertificateNotBefore: Date | null;
  readonly signerCertificateNotAfter: Date | null;
  readonly warnings: string[];
  readonly overallValid: boolean;
}

export class SnapshotVerifier {
  /**
   * Verifies the local signature, optional RFC 3161 token, and signer certificate
   * lifetime, public-key binding, and optional trust chain at the signing time.
   */
  static verify(
    signed: SignedSnapshot,
    verifier: LocalVerifier,
    options: VerifyOptions = {},
  ): VerificationResult {
    if (options.checkTsaRevocation || options.checkSignerRevocation) {
      throw new NotSupportedError(
        "Certificate revocation checking (CRL/OCSP) is not supported in pure TypeScript.",
      );
    }

    const warnings: string[] = [];

    const canonical = signed.getRecordBytes();
    let localOk: boolean;
    if (verifier.algorithmOid !== signed.localSignatureAlgorithmOid) {
      warnings.push(
        `Verifier OID ${verifier.algorithmOid} differs from snapshot OID ${signed.localSignatureAlgorithmOid}.`,
      );
      localOk = false;
    } else {
      localOk = verifier.verify(canonical, signed.localSignature);
    }

    // RFC 3161
    const tsaPresent = signed.rfc3161Token !== null && signed.rfc3161Token.length > 0;
    let tsaOk = false;
    let tsaTime: Date | null = null;
    let tsaSigner: ParsedX509Certificate | null = null;

    if (tsaPresent && signed.rfc3161Token) {
      const tsaRes = Rfc3161TimestampClient.verifyToken(signed.rfc3161Token, canonical, {
        hashAlgorithm: options.tsaHashAlgorithm ?? null,
        trustAnchors: options.tsaTrustAnchors ?? null,
        extraCandidates: options.tsaExtraCandidates ?? null,
      });
      warnings.push(...tsaRes.warnings);
      tsaOk = tsaRes.valid;
      if (tsaOk) {
        tsaTime = tsaRes.timestamp;
        tsaSigner = tsaRes.signerCertificate;
      }
    }

    // Signer certificate lifetime, public-key binding & optional trust-anchor chain
    const certPresent = signed.signerCertificateDer !== null && signed.signerCertificateDer.length > 0;
    let certValidAtSign = true;
    let certTrusted = true;
    let notBefore: Date | null = null;
    let notAfter: Date | null = null;
    const requireSignerTrust = (options.signerTrustAnchors?.length ?? 0) > 0;

    if (certPresent && signed.signerCertificateDer) {
      try {
        const cert = parseX509Certificate(signed.signerCertificateDer);
        notBefore = cert.validFrom;
        notAfter = cert.validTo;

        const signTime = tsaTime ?? signed.record.createdAt;
        const lifetimeOk =
          signTime.getTime() >= notBefore.getTime() && signTime.getTime() <= notAfter.getTime();
        if (!lifetimeOk) {
          warnings.push(
            `Signer cert NotBefore=${notBefore.toISOString()} NotAfter=${notAfter.toISOString()} does not cover signing time ${signTime.toISOString()}.`,
          );
        }

        const keyMatchesSig = verifySignatureWithSpki(
          cert.spkiDer,
          signed.localSignatureAlgorithmOid,
          null,
          canonical,
          signed.localSignature,
        );
        if (!keyMatchesSig) {
          warnings.push("Embedded signer certificate public key does not match the local signature.");
        }

        certValidAtSign = lifetimeOk && keyMatchesSig;

        if (requireSignerTrust && options.signerTrustAnchors) {
          certTrusted = validateCertificateChain(
            cert,
            signTime,
            options.signerTrustAnchors,
            options.signerExtraCandidates ?? [],
            warnings,
          );
        }
      } catch (err) {
        warnings.push(`Failed to parse signer certificate: ${(err as Error).message}`);
        certValidAtSign = false;
        if (requireSignerTrust) certTrusted = false;
      }
    } else if (requireSignerTrust) {
      warnings.push("Signer trust anchors were provided, but snapshot contains no signer certificate.");
      certTrusted = false;
    }

    const overallValid =
      localOk &&
      (!tsaPresent || tsaOk) &&
      (!certPresent || certValidAtSign) &&
      certTrusted;

    return {
      localSignatureValid: localOk,
      rfc3161TokenPresent: tsaPresent,
      rfc3161TokenValid: tsaOk,
      rfc3161Timestamp: tsaTime,
      rfc3161Signer: tsaSigner,
      signerCertificatePresent: certPresent,
      signerCertificateValidAtSignTime: certValidAtSign,
      signerCertificateTrusted: certTrusted,
      signerCertificateNotBefore: notBefore,
      signerCertificateNotAfter: notAfter,
      warnings,
      overallValid,
    };
  }
}
