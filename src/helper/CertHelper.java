import android.os.Process;
import android.system.Os;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * Short-lived device entrypoint (loaded by app_process): installs the module's
 * self-signed CA into the user trust store through the official Conscrypt
 * TrustedCertificateStore.installCertificate path, then verifies it exactly the
 * way Firefox does.
 *
 * The added/removed dirs point at the Conscrypt default user store
 * (/data/misc/keychain/...), which is the directory this device's AndroidCAStore
 * actually enumerates. Writing the per-user mirror (/data/misc/user/0/...) leaves
 * a file the reader never scans.
 *
 * Named by subject_hash_old, aliased user:<hash>.<n>; that prefix is the only
 * one Firefox EnterpriseRoots accepts. No private key, no trust-all hook.
 *
 * argv: <install|status|remove> <ca.pem path>
 */
public final class CertHelper {
    private static final String STORE_CLASS =
            "com.android.org.conscrypt.TrustedCertificateStore";
    private static final File EMPTY_SYSTEM = new File("/dev/null");
    // 目录对齐本机实测枚举口径：SDK35 设备上 AndroidCAStore（reader）扫的是
    // Conscrypt 默认用户库根 /data/misc/keychain；写到 /data/misc/user/0 那份
    // reader 枚举不到（present=0）。writer 必须与 reader 同目录，否则登记形同未落盘。
    private static final File USER_ADDED =
            new File("/data/misc/keychain/cacerts-added");
    private static final File USER_REMOVED =
            new File("/data/misc/keychain/cacerts-removed");
    private static final int SYSTEM_UID = 1000;
    private static final int MAX_BYTES = 256 * 1024;
    private static final String LOGTAG = "EnterpriseRoots";

    public static void main(String[] args) {
        int exit = 1;
        try {
            if (args.length != 2 || Process.myUid() != 0) {
                throw new IllegalArgumentException(
                        "root and two args required (uid=" + Process.myUid()
                                + ", args=" + args.length + ")");
            }
            String op = args[0];
            if (!"install".equals(op) && !"status".equals(op)
                    && !"remove".equals(op)) {
                throw new IllegalArgumentException("unsupported op: " + op);
            }

            X509Certificate cert = loadAndValidate(args[1]);
            byte[] expectedDer = cert.getEncoded();

            Class<?> storeClass = Class.forName(STORE_CLASS);
            Object store = storeClass.getConstructor().newInstance();
            Object writer = storeClass
                    .getConstructor(File.class, File.class, File.class)
                    .newInstance(EMPTY_SYSTEM, USER_ADDED, USER_REMOVED);

            dropToSystemUid();

            List<Root> roots = gatherEnterpriseRoots();
            String alias = matchAlias(roots, expectedDer);
            if ("install".equals(op) && alias.isEmpty()) {
                invoke(writer, "installCertificate",
                        new Class<?>[]{X509Certificate.class}, cert);
                roots = gatherEnterpriseRoots();
                alias = matchAlias(roots, expectedDer);
            } else if ("remove".equals(op)) {
                for (String gone : matchStoreAliases(store, expectedDer)) {
                    invoke(store, "deleteCertificateEntry",
                            new Class<?>[]{String.class}, gone);
                }
                roots = gatherEnterpriseRoots();
                alias = matchAlias(roots, expectedDer);
            }

            boolean present = !alias.isEmpty();
            boolean ok = "status".equals(op)
                    || ("install".equals(op) && present)
                    || ("remove".equals(op) && !present);
            System.out.println("GH_CERT_V1");
            System.out.println("ok=" + (ok ? 1 : 0));
            System.out.println("present=" + (present ? 1 : 0));
            System.out.println("alias=" + alias);
            System.out.println("roots=" + roots.size());
            exit = ok ? 0 : 1;
        } catch (Throwable t) {
            Throwable c = t;
            for (int i = 0; i < 8 && c != null; i++) {
                Throwable next = c.getCause();
                if (next == null) break;
                c = next;
            }
            System.out.println("GH_CERT_V1");
            System.out.println("ok=0");
            System.out.println("present=0");
            System.out.println("alias=");
            System.out.println("roots=0");
            String msg = (c == null ? t : c).toString()
                    .replace('\n', ' ').replace('\r', ' ');
            if (msg.length() > 200) msg = msg.substring(0, 200);
            System.out.println("detail=" + msg);
        } finally {
            System.out.flush();
            System.err.flush();
            System.exit(exit);
        }
    }

    private static X509Certificate loadAndValidate(String path) throws Exception {
        File file = new File(path);
        if (!file.isFile() || file.length() <= 0 || file.length() > MAX_BYTES) {
            throw new IllegalArgumentException("cert missing or oversized: " + path);
        }
        byte[] input = new byte[(int) file.length()];
        try (FileInputStream in = new FileInputStream(file)) {
            int off = 0;
            while (off < input.length) {
                int n = in.read(input, off, input.length - off);
                if (n < 0) throw new IllegalArgumentException("cert truncated");
                off += n;
            }
        }
        X509Certificate cert = (X509Certificate) CertificateFactory
                .getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(input));
        if (cert.getBasicConstraints() < 0) {
            throw new IllegalArgumentException("not a CA cert");
        }
        if (!cert.getSubjectX500Principal()
                .equals(cert.getIssuerX500Principal())) {
            throw new IllegalArgumentException("CA not self-issued");
        }
        cert.verify(cert.getPublicKey());
        boolean[] ku = cert.getKeyUsage();
        if (ku != null && (ku.length <= 5 || !ku[5])) {
            throw new IllegalArgumentException("CA lacks keyCertSign");
        }
        return cert;
    }

    private static void dropToSystemUid() throws Exception {
        Os.setgid(SYSTEM_UID);
        Os.setuid(SYSTEM_UID);
        if (Process.myUid() != SYSTEM_UID) {
            throw new SecurityException("failed to drop to system uid");
        }
    }

    /**
     * Body of mozilla/gecko-dev
     * mobile/android/geckoview/src/main/java/org/mozilla/gecko/EnterpriseRoots.java
     * (blob 0aacef39a4024fd7086c469cab15eee610243c9e, MPL 2.0), copied as-is.
     * Two mechanical edits only: @WrapForJNI is dropped (that annotation class
     * exists only inside Gecko), and each collected root keeps its alias so this
     * entrypoint can report the alias Firefox will import. The selection rule is
     * untouched: AndroidCAStore, ks.load(null), isCertificateEntry(alias),
     * alias.startsWith("user:"), getEncoded(). Never add a second predicate here:
     * a private filter is how the mount target and the mount check drift apart.
     */
    private static List<Root> gatherEnterpriseRoots() {
        final List<Root> roots = new ArrayList<Root>();

        // The KeyStore "AndroidCAStore" contains the certificates we're
        // interested in.
        final KeyStore ks;
        try {
            ks = KeyStore.getInstance("AndroidCAStore");
        } catch (final KeyStoreException kse) {
            note("getInstance() failed", kse);
            return roots;
        }
        try {
            ks.load(null);
        } catch (final CertificateException ce) {
            note("load() failed", ce);
            return roots;
        } catch (final IOException ioe) {
            note("load() failed", ioe);
            return roots;
        } catch (final NoSuchAlgorithmException nsae) {
            note("load() failed", nsae);
            return roots;
        }
        // Given the KeyStore, we get an identifier for each object in it. For
        // each one that is a Certificate, we try to distinguish between
        // entries that shipped with the OS and entries that were added by the
        // user or an administrator. The former we ignore and the latter we
        // collect and return.
        final Enumeration<String> aliases;
        try {
            aliases = ks.aliases();
        } catch (final KeyStoreException kse) {
            note("aliases() failed", kse);
            return roots;
        }
        while (aliases.hasMoreElements()) {
            final String alias = aliases.nextElement();
            final boolean isCertificate;
            try {
                isCertificate = ks.isCertificateEntry(alias);
            } catch (final KeyStoreException kse) {
                note("isCertificateEntry() failed", kse);
                continue;
            }
            // Built-in certificate aliases start with "system:", whereas
            // 3rd-party certificate aliases start with "user:". It's
            // unfortunate to be relying on this implementation detail, but
            // there appears to be no other way to differentiate between the
            // two.
            if (isCertificate && alias.startsWith("user:")) {
                final Certificate certificate;
                try {
                    certificate = ks.getCertificate(alias);
                } catch (final KeyStoreException kse) {
                    note("getCertificate() failed", kse);
                    continue;
                }
                try {
                    roots.add(new Root(alias, certificate.getEncoded()));
                } catch (final CertificateEncodingException cee) {
                    note("getEncoded() failed", cee);
                }
            }
        }
        return roots;
    }

    /** Alias of the gathered root whose DER equals ours, or "" when absent. */
    private static String matchAlias(List<Root> roots, byte[] expectedDer) {
        for (Root root : roots) {
            if (MessageDigest.isEqual(expectedDer, root.der)) return root.alias;
        }
        return "";
    }

    /** Same user: predicate as the gather above; used to find entries to delete. */
    private static List<String> matchStoreAliases(Object store, byte[] expectedDer)
            throws Exception {
        Object raw = invoke(store, "userAliases", new Class<?>[0]);
        if (!(raw instanceof java.util.Set)) return Collections.emptyList();
        List<String> out = new ArrayList<>();
        for (Object v : (java.util.Set<?>) raw) {
            if (!(v instanceof String)) continue;
            String alias = (String) v;
            Object c = invoke(store, "getCertificate",
                    new Class<?>[]{String.class}, alias);
            if (c instanceof Certificate
                    && MessageDigest.isEqual(expectedDer,
                            ((Certificate) c).getEncoded())) {
                out.add(alias);
            }
        }
        Collections.sort(out);
        return out;
    }

    private static void note(String what, Throwable t) {
        System.err.println(LOGTAG + ": " + what + ": " + t);
    }

    private static Object invoke(Object receiver, String name,
            Class<?>[] types, Object... args) throws Exception {
        Method m = receiver.getClass().getMethod(name, types);
        try {
            return m.invoke(receiver, args);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw e;
        }
    }

    private static final class Root {
        final String alias;
        final byte[] der;

        Root(String alias, byte[] der) {
            this.alias = alias;
            this.der = der;
        }
    }
}
