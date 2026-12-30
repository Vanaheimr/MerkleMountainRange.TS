import { X509Certificate } from "node:crypto";
import { type LocalVerifier, NodeCryptoLocalVerifier } from "./localSigner.js";
import { Rfc3161TimestampClient, validateCertificateChain } from "./rfc3161.js";
import { type HashAlgorithmName, SignatureAlgorithmInfo } from "./signatureAlgorithm.js";
import type { SignedSnapshot } from "./signedSnapshot.js";

export interface VerifyOptions {
  tsaHashAlgorithm?: HashAlgorithmName | null;
  tsaTrustAnchors?: X509Certificate[] | null;
  tsaExtraCandidates?: X509Certificate[] | null;
  checkTsaRevocation?: boolean;
  signerTrustAnchors?: X509Certificate[] | null;
  signerExtraCandidates?: X509Certificate[] | null;
  checkSignerRevocation?: boolean;
}

export interface VerificationResult {
  readonly localSignatureValid: boolean;
  readonly rfc3161TokenPresent: boolean;
  readonly rfc3161TokenValid: boolean;
  readonly rfc3161Timestamp: Date | null;
  readonly rfc3161Signer: X509Certificate | null;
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
    const warnings: string[] = [];

    if (verifier.algorithmOid !== signed.localSignatureAlgorithmOid) {
      warnings.push(
        `Verifier OID ${verifier.algorithmOid} differs from snapshot OID ${signed.localSignatureAlgorithmOid}.`,
      );
    }

    const canonical = signed.record.toCanonicalBytes();
    const localOk = verifier.verify(canonical, signed.localSignature);

    // RFC 3161
    const tsaPresent = signed.rfc3161Token !== null && signed.rfc3161Token.length > 0;
    let tsaOk = false;
    let tsaTime: Date | null = null;
    let tsaSigner: X509Certificate | null = null;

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
        const cert = new X509Certificate(Buffer.from(signed.signerCertificateDer));
        notBefore = new Date(cert.validFrom);
        notAfter = new Date(cert.validTo);

        const signTime = tsaTime ?? signed.record.createdAt;
        const lifetimeOk =
          signTime.getTime() >= notBefore.getTime() && signTime.getTime() <= notAfter.getTime();
        if (!lifetimeOk) {
          warnings.push(
            `Signer cert NotBefore=${notBefore.toISOString()} NotAfter=${notAfter.toISOString()} does not cover signing time ${signTime.toISOString()}.`,
          );
        }

        const keyMatchesSig = verifySignatureWithCertificate(
          cert,
          signed.localSignatureAlgorithmOid,
          canonical,
          signed.localSignature,
          warnings,
        );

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

function verifySignatureWithCertificate(
  cert: X509Certificate,
  algorithmOid: string,
  canonicalData: Uint8Array,
  signature: Uint8Array,
  warnings: string[],
): boolean {
  const alg = SignatureAlgorithmInfo.fromOid(algorithmOid);
  if (!alg) {
    warnings.push(`Unknown signature OID ${algorithmOid}; cannot verify signer certificate binding.`);
    return false;
  }

  try {
    const certVerifier = new NodeCryptoLocalVerifier(cert.publicKey, alg);
    if (!certVerifier.verify(canonicalData, signature)) {
      warnings.push("Embedded signer certificate public key does not match the local signature.");
      return false;
    }
    return true;
  } catch (err) {
    warnings.push(`Failed to verify signer certificate binding: ${(err as Error).message}`);
    return false;
  }
}
