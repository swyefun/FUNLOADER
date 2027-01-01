package com.swyefun.funloader;

import android.util.Log;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Re-signs a Keymaster attestation leaf with the embedded keybox and forces verified boot state. */
final class CertForge {
    private static final String TAG = "FUNLOADER";
    static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final int OS_VERSION_ANDROID_8_1 = 81000;

    private CertForge() {}

    static X509Certificate forge(X509Certificate original) {
        if (original == null) return null;
        try {
            if (original.getExtensionValue(ATTESTATION_OID) == null) return null;
            Der.Node cert = Der.parse(original.getEncoded());
            if (!cert.isUniversal(16)) return null;
            List<Der.Node> certChildren = cert.children();
            if (certChildren.size() < 3) return null;
            Der.Node tbs = certChildren.get(0);
            Der.Node outerAlg = certChildren.get(1);

            String sigOid = algorithmOid(outerAlg);
            Keybox.Scheme scheme = null;
            String jcaAlg = null;
            if (sigOid.startsWith("1.2.840.10045.4")) {
                scheme = Keybox.schemes().get("EC");
                jcaAlg = mapEcdsaJca(sigOid);
            } else if (sigOid.startsWith("1.2.840.113549.1.1")) {
                scheme = Keybox.schemes().get("RSA");
                jcaAlg = mapRsaJca(sigOid);
            }
            if (scheme == null) return null;
            if (jcaAlg == null) {
                // Unsupported original digest; use SHA-256, keeping the same key family.
                Map<String, Keybox.Scheme> all = Keybox.schemes();
                scheme = all.get("EC");
                jcaAlg = "SHA256withECDSA";
                if (scheme == null) return null;
            }

            byte[] extValue = original.getExtensionValue(ATTESTATION_OID);
            byte[] newAttestation = buildHackedAttestation(extValue);
            if (newAttestation == null) return null;

            byte[] newTbs = rebuildTbs(tbs, newAttestation);
            if (newTbs == null) return null;

            Signature signer = Signature.getInstance(jcaAlg);
            signer.initSign(scheme.privateKey);
            signer.update(newTbs);
            byte[] signature = signer.sign();
            byte[] bitString = new byte[signature.length + 1];
            bitString[0] = 0;
            System.arraycopy(signature, 0, bitString, 1, signature.length);

            byte[] newCertDer = Der.sequence(
                    newTbs,
                    outerAlg.raw(),
                    Der.encode(Der.CLASS_UNIVERSAL, 3, false, bitString)
            );

            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            Certificate parsed = cf.generateCertificate(new ByteArrayInputStream(newCertDer));
            if (!(parsed instanceof X509Certificate)) return null;
            X509Certificate result = (X509Certificate) parsed;
            Log.i(TAG, "forged attestation leaf, issuer=" + result.getIssuerDN());
            return result;
        } catch (Throwable t) {
            Log.e(TAG, "forge failed", t);
            return null;
        }
    }

    static Certificate[] buildChain(X509Certificate forgedLeaf) {
        if (forgedLeaf == null) return null;
        String sig = forgedLeaf.getSigAlgName().toUpperCase(Locale.US);
        Keybox.Scheme scheme = Keybox.schemes().get(sig.contains("ECDSA") ? "EC" : "RSA");
        if (scheme == null) scheme = Keybox.schemes().get("EC");
        if (scheme == null) return null;
        List<Certificate> chain = new ArrayList<>();
        chain.add(forgedLeaf);
        chain.addAll(scheme.chain);
        return chain.toArray(new Certificate[0]);
    }

    private static byte[] rebuildTbs(Der.Node tbs, byte[] newAttestation) {
        if (!tbs.isUniversal(16)) return null;
        List<byte[]> parts = new ArrayList<>();
        boolean replaced = false;
        for (Der.Node child : tbs.children()) {
            if (child.isContext(3)) {
                byte[] extensions = rebuildExtensions(child, newAttestation);
                if (extensions == null) return null;
                parts.add(extensions);
                replaced = true;
            } else {
                parts.add(child.raw());
            }
        }
        if (!replaced) return null;
        return Der.sequence(parts.toArray(new byte[0][]));
    }

    private static byte[] rebuildExtensions(Der.Node explicitExtensions, byte[] newAttestation) {
        try {
            // [3] EXPLICIT Extensions
            Der.Node extensionsSeq = Der.parse(explicitExtensions.content());
            if (!extensionsSeq.isUniversal(16)) return null;
            List<byte[]> rebuilt = new ArrayList<>();
            boolean found = false;
            for (Der.Node ext : extensionsSeq.children()) {
                if (!ext.isUniversal(16)) {
                    rebuilt.add(ext.raw());
                    continue;
                }
                List<Der.Node> fields = ext.children();
                if (fields.isEmpty()) {
                    rebuilt.add(ext.raw());
                    continue;
                }
                Der.Node oidNode = fields.get(0);
                if (!oidNode.isUniversal(6) || !ATTESTATION_OID.equals(Der.oidToString(oidNode))) {
                    rebuilt.add(ext.raw());
                    continue;
                }
                List<byte[]> newFields = new ArrayList<>();
                boolean valueReplaced = false;
                for (int i = 0; i < fields.size(); i++) {
                    Der.Node f = fields.get(i);
                    if (i == fields.size() - 1 && f.isUniversal(4)) {
                        newFields.add(Der.encode(Der.CLASS_UNIVERSAL, 4, false, newAttestation));
                        valueReplaced = true;
                    } else {
                        newFields.add(f.raw());
                    }
                }
                if (!valueReplaced) return null;
                rebuilt.add(Der.sequence(newFields.toArray(new byte[0][])));
                found = true;
            }
            if (!found) return null;
            byte[] extensionsDer = Der.sequence(rebuilt.toArray(new byte[0][]));
            return Der.encode(explicitExtensions.tagClass, explicitExtensions.tagNum,
                    explicitExtensions.constructed, extensionsDer);
        } catch (Throwable t) {
            Log.e(TAG, "rebuildExtensions failed", t);
            return null;
        }
    }

    private static byte[] buildHackedAttestation(byte[] extensionValue) {
        try {
            Der.Node octet = Der.parse(extensionValue);
            if (!octet.isUniversal(4)) return null;
            byte[] attestationDer = octet.content();
            // Some Java implementations return one extra OCTET STRING wrapper here.
            if (attestationDer.length > 0 && attestationDer[0] == 0x04) {
                try {
                    Der.Node inner = Der.parse(attestationDer);
                    if (inner.isUniversal(4)) attestationDer = inner.content();
                } catch (Throwable ignored) {
                }
            }
            Der.Node attestation = Der.parse(attestationDer);
            if (!attestation.isUniversal(16)) return null;
            List<Der.Node> fields = attestation.children();
            if (fields.size() < 8) return null;

            int teeIndex = -1;
            for (int candidate : new int[]{7, 6}) {
                if (candidate < fields.size() && fields.get(candidate).isUniversal(16)
                        && containsContextTag(fields.get(candidate), 704)) {
                    teeIndex = candidate;
                    break;
                }
            }
            if (teeIndex < 0) return null;

            byte[] teeEnforced = rebuildTeeEnforced(fields.get(teeIndex));
            if (teeEnforced == null) return null;
            List<byte[]> newFields = new ArrayList<>();
            for (int i = 0; i < fields.size(); i++) {
                newFields.add(i == teeIndex ? teeEnforced : fields.get(i).raw());
            }
            return Der.sequence(newFields.toArray(new byte[0][]));
        } catch (Throwable t) {
            Log.e(TAG, "buildHackedAttestation failed", t);
            return null;
        }
    }

    private static boolean containsContextTag(Der.Node sequence, int tag) {
        if (!sequence.isUniversal(16)) return false;
        for (Der.Node child : sequence.children()) {
            if (child.isContext(tag)) return true;
        }
        return false;
    }

    private static byte[] rebuildTeeEnforced(Der.Node original) {
        List<byte[]> out = new ArrayList<>();
        boolean has704 = false;
        boolean has705 = false;
        for (Der.Node child : original.children()) {
            if (child.isContext(704)) {
                out.add(buildTaggedRootOfTrust(child));
                has704 = true;
            } else if (child.isContext(705)) {
                out.add(buildTaggedOsVersion(child));
                has705 = true;
            } else {
                out.add(child.raw());
            }
        }
        if (!has704) out.add(buildTaggedRootOfTrust(null));
        if (!has705) out.add(buildTaggedOsVersion(null));
        return Der.sequence(out.toArray(new byte[0][]));
    }

    private static byte[] buildTaggedRootOfTrust(Der.Node original) {
        boolean constructed = original == null || original.constructed;
        byte[] bootKey = null;
        byte[] bootHash = null;
        if (original != null) {
            try {
                byte[] content = original.content();
                Der.Node rootSeq = original.constructed ? Der.parse(content) : null;
                if (rootSeq != null && rootSeq.isUniversal(16) && rootSeq.children().size() >= 4) {
                    Der.Node keyNode = rootSeq.children().get(0);
                    Der.Node hashNode = rootSeq.children().get(3);
                    if (keyNode.isUniversal(4)) bootKey = keyNode.content();
                    if (hashNode.isUniversal(4)) bootHash = hashNode.content();
                }
            } catch (Throwable ignored) {
            }
        }
        if (bootKey == null || bootKey.length == 0 || isAllZero(bootKey)) {
            bootKey = hexOrDigest(readSystemProperty("ro.boot.vbmeta.public_key_digest"), 32, "boot-key");
        }
        if (bootHash == null || bootHash.length == 0 || isAllZero(bootHash)) {
            bootHash = hexOrDigest(readSystemProperty("ro.boot.vbmeta.digest"), 32, "boot-hash");
        }
        byte[] rootFields = Der.concat(Arrays.asList(
                Der.encode(Der.CLASS_UNIVERSAL, 4, false, bootKey),
                Der.encode(Der.CLASS_UNIVERSAL, 1, false, new byte[]{(byte) 0xFF}),
                Der.encode(Der.CLASS_UNIVERSAL, 10, false, new byte[]{0}),
                Der.encode(Der.CLASS_UNIVERSAL, 4, false, bootHash)
        ));
        byte[] rootSeq = Der.encode(Der.CLASS_UNIVERSAL, 16, true, rootFields);
        byte[] content = constructed ? rootSeq : rootFields;
        return Der.encode(Der.CLASS_CONTEXT, 704, constructed, content);
    }

    private static byte[] buildTaggedOsVersion(Der.Node original) {
        boolean constructed = original == null || original.constructed;
        byte[] integerDer = Der.integer(OS_VERSION_ANDROID_8_1);
        byte[] content = integerDer;
        if (!constructed) {
            content = Der.parse(integerDer).content();
        }
        return Der.encode(Der.CLASS_CONTEXT, 705, constructed, content);
    }

    private static boolean isAllZero(byte[] data) {
        for (byte b : data) if (b != 0) return false;
        return true;
    }

    private static byte[] hexOrDigest(String hex, int expectedBytes, String seed) {
        if (hex != null) {
            String clean = hex.trim();
            if (clean.length() == expectedBytes * 2) {
                try {
                    byte[] out = new byte[expectedBytes];
                    for (int i = 0; i < out.length; i++) {
                        out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
                    }
                    return out;
                } catch (Throwable ignored) {
                }
            }
        }
        try {
            return MessageDigest.getInstance("SHA-256").digest(("FUNLOADER-" + seed).getBytes("UTF-8"));
        } catch (Throwable t) {
            byte[] fallback = new byte[expectedBytes];
            Arrays.fill(fallback, (byte) 0x42);
            return fallback;
        }
    }

    private static String readSystemProperty(String key) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get = sp.getMethod("get", String.class, String.class);
            Object value = get.invoke(null, key, null);
            return value == null ? null : value.toString();
        } catch (Throwable t) {
            return null;
        }
    }

    private static String algorithmOid(Der.Node algId) {
        try {
            if (!algId.isUniversal(16)) return "";
            List<Der.Node> fields = algId.children();
            if (fields.isEmpty() || !fields.get(0).isUniversal(6)) return "";
            return Der.oidToString(fields.get(0));
        } catch (Throwable t) {
            return "";
        }
    }

    private static String mapEcdsaJca(String oid) {
        switch (oid) {
            case "1.2.840.10045.4.3.2":
                return "SHA256withECDSA";
            case "1.2.840.10045.4.3.3":
                return "SHA384withECDSA";
            case "1.2.840.10045.4.3.4":
                return "SHA512withECDSA";
            case "1.2.840.10045.4.1":
                return "SHA1withECDSA";
            default:
                return null;
        }
    }

    private static String mapRsaJca(String oid) {
        switch (oid) {
            case "1.2.840.113549.1.1.11":
                return "SHA256withRSA";
            case "1.2.840.113549.1.1.12":
                return "SHA384withRSA";
            case "1.2.840.113549.1.1.13":
                return "SHA512withRSA";
            case "1.2.840.113549.1.1.5":
                return "SHA1withRSA";
            default:
                return null;
        }
    }
}
