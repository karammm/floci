package io.floci.aws.services.rolesanywhere;

import io.floci.aws.services.iam.ServiceRoleSessions;
import io.floci.aws.services.rolesanywhere.model.AttributeMapping;
import io.floci.aws.services.rolesanywhere.model.MappingRule;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.jboss.logging.Logger;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What a session takes from the certificate that authenticated it: its default name and the
 * session tags a profile's attribute mappings select ({@code x509Subject/CN}, {@code x509Issuer/O},
 * {@code x509SAN/URI}), as the IAM Roles Anywhere User Guide's "trust model" and "Certificate attribute mapping" give
 * them.
 *
 * @param tags the session tags
 * @param unmapped the specifiers selected by a mapping whose value a session tag does not take, by certificate field
 */
record CertificateAttributes(Map<String, String> tags, Map<String, List<String>> unmapped) {

    static final String SUBJECT = "x509Subject";
    static final String ISSUER = "x509Issuer";
    static final String SAN = "x509SAN";
    static final String ALL = "*";
    static final String SAN_DNS = "DNS";
    static final String SAN_URI = "URI";
    static final String SAN_NAME = "Name/";

    private static final Logger LOG = Logger.getLogger(CertificateAttributes.class);

    private static final int GENERAL_NAME_DNS = 2;
    private static final int GENERAL_NAME_DIRECTORY = 4;
    private static final int GENERAL_NAME_URI = 6;

    /** "The default role session name [...] is the serial number of the X.509 certificate", hex-encoded. */
    static String defaultSessionName(X509Certificate certificate) {
        return certificate.getSerialNumber().toString(16);
    }

    static CertificateAttributes map(X509Certificate certificate, List<AttributeMapping> mappings) {
        CertificateAttributes attributes = new CertificateAttributes(new LinkedHashMap<>(), new LinkedHashMap<>());
        for (AttributeMapping mapping : mappings) {
            String field = mapping.getCertificateField();
            Map<String, String> values = switch (field) {
                case SUBJECT -> values(certificate.getSubjectX500Principal(), "");
                case ISSUER -> values(certificate.getIssuerX500Principal(), "");
                case SAN -> alternativeNames(certificate);
                default -> Map.of();
            };
            for (MappingRule rule : mapping.getMappingRules()) {
                attributes.add(field, rule.getSpecifier(), values);
            }
        }
        return attributes;
    }

    private void add(String field, String specifier, Map<String, String> values) {
        boolean all = specifier.endsWith(ALL);
        String prefix = all ? specifier.substring(0, specifier.length() - ALL.length()) : specifier;
        values.forEach((name, value) -> {
            boolean selected = all ? name.startsWith(prefix) : name.equalsIgnoreCase(specifier);
            if (!selected) {
                return;
            }
            String key = field + "/" + name;
            if (ServiceRoleSessions.takesSessionTag(key, value)) {
                tags.put(key, value);
            } else {
                unmapped.computeIfAbsent(field, ignored -> new ArrayList<>()).add(name);
            }
        });
    }

    /** The common names of the certificate's subject, joined as a session tag's are; null for none. */
    static String commonName(X509Certificate certificate) {
        return values(certificate.getSubjectX500Principal(), "").get("CN");
    }

    /**
     * The attributes of a distinguished name under {@code prefix} and their name, several of one type being "a single
     * string, separating them with forward slashes (/) in the order they appear in the certificate".
     */
    private static Map<String, String> values(X500Principal name, String prefix) {
        Map<String, String> values = new LinkedHashMap<>();
        for (RDN rdn : X500Name.getInstance(name.getEncoded()).getRDNs()) {
            for (AttributeTypeAndValue attribute : rdn.getTypesAndValues()) {
                if (attribute.getValue() instanceof ASN1String text) {
                    values.merge(prefix + typeName(attribute), text.getString(), (first, next) -> first + "/" + next);
                }
            }
        }
        return values;
    }

    /** The name RFC 2253 gives the attribute's type, as the JDK writes it, or the OID of a type it gives none. */
    private static String typeName(AttributeTypeAndValue attribute) {
        try {
            String written = new X500Principal(new X500Name(new RDN[] {new RDN(attribute)}).getEncoded())
                    .getName(X500Principal.RFC2253);
            return written.substring(0, written.indexOf('='));
        } catch (IOException e) {
            throw new UncheckedIOException("A distinguished name that was read cannot be written", e);
        }
    }

    /** The first DNS name, URI and directory name of the subject alternative name extension. */
    private static Map<String, String> alternativeNames(X509Certificate certificate) {
        Map<String, String> values = new LinkedHashMap<>();
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            LOG.debugv("The subject alternative names of a certificate cannot be read: {0}", e.getMessage());
            return values;
        }
        if (names == null) {
            return values;
        }
        boolean directoryName = false;
        for (List<?> name : names) {
            int type = (Integer) name.getFirst();
            if (type == GENERAL_NAME_DNS) {
                values.putIfAbsent(SAN_DNS, (String) name.get(1));
            } else if (type == GENERAL_NAME_URI) {
                values.putIfAbsent(SAN_URI, (String) name.get(1));
            } else if (type == GENERAL_NAME_DIRECTORY && !directoryName) {
                directoryName = true;
                values.putAll(values(new X500Principal((String) name.get(1)), SAN_NAME));
            }
        }
        return values;
    }

    /** What AWS appends to a refused session's message when a mapping gave no tag; empty when each did. */
    String unmappedSuffix() {
        if (unmapped.isEmpty()) {
            return "";
        }
        return String.format(Locale.ROOT,
                ". Some attributes failed to be mapped into session tags. Issuer: [ %s ]; Subject: [ %s ]; SAN: [ %s ]",
                unmappedIn(ISSUER), unmappedIn(SUBJECT), unmappedIn(SAN));
    }

    private String unmappedIn(String field) {
        return String.join(", ", unmapped.getOrDefault(field, List.of()));
    }
}
