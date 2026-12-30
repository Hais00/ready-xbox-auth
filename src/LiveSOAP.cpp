// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus (commit 75c6fe755b245cfdb31086697c0d188e855c969a) Live device registration,
// WS-Trust RST2.srf SOAP builder/signer/verifier/decryptor, and Launchme (commit 49362d1a5f94a98796514e296e648a20bdc56fda)
// TokenBroker login & Store ticket exchanges.
#include <ready/xbox/LiveAuth.hpp>

#include <CommonCrypto/CommonCryptor.h>
#include <libxml/c14n.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xpath.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <memory>

namespace ready::xbox {
namespace {

constexpr std::string_view kDeviceAddURL = "https://login.live.com/ppsecure/deviceaddcredential.srf";
constexpr std::string_view kRST2URL = "https://login.live.com/RST2.srf";
constexpr std::string_view kHMACKeyUsage = "WS-SecureConversationWS-SecureConversation";
constexpr std::string_view kDerivedAlgo = "urn:liveid:SP800108_CTR_HMAC_SHA256_DOUBLEDERIVED";
constexpr std::string_view kSigMethodHMAC = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
constexpr std::string_view kSigMethodRSA = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
constexpr std::string_view kTransformExcC14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
constexpr std::string_view kDigestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
constexpr std::string_view kAuthInfoHostingDefault = "{DF60E2DF-88AD-4526-AE21-83D130EF0F68}";
constexpr std::string_view kRequestParams = "AQAAAAIAAABsYwQAAAAxMDMz";
constexpr std::string_view kWindowsClientString = "b4d/QB7Zy5pjUAY9ByQ1echTyTITx6ZCErOEztuIVtw=";
constexpr std::int64_t kDeviceRenewalMargin = 300;

struct XMLDocDeleter {
    void operator()(xmlDocPtr doc) const {
        if (doc) xmlFreeDoc(doc);
    }
};
using XMLDocPtr = std::unique_ptr<xmlDoc, XMLDocDeleter>;

struct XPathCtxDeleter {
    void operator()(xmlXPathContextPtr ctx) const {
        if (ctx) xmlXPathFreeContext(ctx);
    }
};
using XPathCtxPtr = std::unique_ptr<xmlXPathContext, XPathCtxDeleter>;

struct XPathObjDeleter {
    void operator()(xmlXPathObjectPtr obj) const {
        if (obj) xmlXPathFreeObject(obj);
    }
};
using XPathObjPtr = std::unique_ptr<xmlXPathObject, XPathObjDeleter>;

XMLDocPtr parseXMLSafe(std::string_view xml) {
    if (xml.empty() || xml.size() > 8 * 1024 * 1024) {
        throw Error("invalid_response", "Invalid XML response size");
    }
    // Never load external entities or resolve DTDs (XXE-safe).
    constexpr int kFlags = XML_PARSE_NONET | XML_PARSE_COMPACT | XML_PARSE_NOBLANKS;
    xmlDocPtr raw = xmlReadMemory(xml.data(), static_cast<int>(xml.size()), nullptr, "UTF-8", kFlags);
    if (!raw) {
        throw Error("invalid_response", "Malformed XML document");
    }
    return XMLDocPtr(raw);
}

XMLDocPtr parseXMLFragmentSafe(std::string_view xml) {
    // Strip optional XML declaration before wrapping with SOAP/WS-Trust namespaces so decrypted
    // fragments relying on the outer Envelope's xmlns:* declarations parse cleanly without errors.
    while (!xml.empty() && std::isspace(static_cast<unsigned char>(xml.front()))) xml.remove_prefix(1);
    if (xml.rfind("<?xml", 0) == 0) {
        const auto end = xml.find("?>");
        if (end != xml.npos) xml.remove_prefix(end + 2);
    }
    std::string wrapped =
        "<__ready_wrap"
        " xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:ps=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\""
        " xmlns:psf=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\""
        " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\""
        " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
        " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
        " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
        " xmlns:wssc=\"http://schemas.xmlsoap.org/ws/2005/02/sc\""
        " xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\""
        " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">";
    wrapped.append(xml);
    wrapped.append("</__ready_wrap>");
    return parseXMLSafe(wrapped);
}

xmlNodePtr firstElementChild(xmlNodePtr parent) {
    if (!parent) return nullptr;
    for (xmlNodePtr cur = parent->children; cur; cur = cur->next) {
        if (cur->type == XML_ELEMENT_NODE) return cur;
    }
    return nullptr;
}

std::string nodeName(xmlNodePtr node) {
    if (!node || !node->name) return {};
    std::string_view name(reinterpret_cast<const char*>(node->name));
    if (!node->ns) {
        const auto colon = name.find(':');
        if (colon != name.npos) name.remove_prefix(colon + 1);
    }
    return std::string(name);
}

std::string nodeText(xmlNodePtr node) {
    if (!node) return {};
    xmlChar* content = xmlNodeGetContent(node);
    if (!content) return {};
    std::string out(reinterpret_cast<const char*>(content));
    xmlFree(content);
    return out;
}

std::string trim(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) {
        text.remove_prefix(1);
    }
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) {
        text.remove_suffix(1);
    }
    return std::string(text);
}

xmlNodePtr firstChildElement(xmlNodePtr parent, std::string_view localName) {
    if (!parent) return nullptr;
    for (xmlNodePtr cur = parent->children; cur; cur = cur->next) {
        if (cur->type == XML_ELEMENT_NODE && nodeName(cur) == localName) {
            return cur;
        }
    }
    return nullptr;
}

std::string getAttrLocal(xmlNodePtr node, std::string_view localName) {
    if (!node) return {};
    for (xmlAttrPtr attr = node->properties; attr; attr = attr->next) {
        if (attr->name && std::string_view(reinterpret_cast<const char*>(attr->name)) == localName) {
            xmlChar* val = xmlNodeListGetString(node->doc, attr->children, 1);
            if (!val) return {};
            std::string out(reinterpret_cast<const char*>(val));
            xmlFree(val);
            return out;
        }
    }
    return {};
}

xmlNodePtr findById(xmlNodePtr node, std::string_view targetID) {
    if (!node || targetID.empty()) return nullptr;
    if (node->type == XML_ELEMENT_NODE) {
        if (getAttrLocal(node, "Id") == targetID || getAttrLocal(node, "id") == targetID) {
            return node;
        }
    }
    for (xmlNodePtr cur = node->children; cur; cur = cur->next) {
        if (xmlNodePtr found = findById(cur, targetID)) {
            return found;
        }
    }
    return nullptr;
}

xmlNodePtr findDescendant(xmlNodePtr node, std::string_view localName) {
    if (!node) return nullptr;
    for (xmlNodePtr cur = node->children; cur; cur = cur->next) {
        if (cur->type == XML_ELEMENT_NODE) {
            if (nodeName(cur) == localName) return cur;
            if (xmlNodePtr found = findDescendant(cur, localName)) return found;
        }
    }
    return nullptr;
}

void setElementText(xmlNodePtr node, std::string_view value) {
    xmlChar* escaped = xmlEncodeSpecialChars(node->doc, reinterpret_cast<const xmlChar*>(std::string(value).c_str()));
    xmlNodeSetContent(node, escaped ? escaped : BAD_CAST "");
    if (escaped) xmlFree(escaped);
}

std::string canonicalizeSubtree(xmlDocPtr doc, xmlNodePtr root) {
    xmlChar* dumped = nullptr;
    int len = -1;
    if (!root) {
        len = xmlC14NDocDumpMemory(doc, nullptr, XML_C14N_EXCLUSIVE_1_0, nullptr, 0, &dumped);
    } else {
        XPathCtxPtr ctx(xmlXPathNewContext(doc));
        if (!ctx) {
            throw Error("internal_error", "Failed to create XPath context");
        }
        ctx->node = root;
        XPathObjPtr obj(xmlXPathEvalExpression(BAD_CAST "(.//. | .//@* | .//namespace::*)", ctx.get()));
        if (!obj || !obj->nodesetval) {
            throw Error("internal_error", "Failed to evaluate C14N nodeset");
        }
        len = xmlC14NDocDumpMemory(doc, obj->nodesetval, XML_C14N_EXCLUSIVE_1_0, nullptr, 0, &dumped);
    }
    if (len < 0 || !dumped) {
        if (dumped) xmlFree(dumped);
        throw Error("internal_error", "XML canonicalization failed");
    }
    std::string out(reinterpret_cast<const char*>(dumped), static_cast<std::size_t>(len));
    xmlFree(dumped);
    return out;
}

std::string dumpDocUTF8(xmlDocPtr doc) {
    xmlChar* mem = nullptr;
    int size = 0;
    xmlDocDumpFormatMemoryEnc(doc, &mem, &size, "UTF-8", 0);
    if (!mem || size <= 0) {
        if (mem) xmlFree(mem);
        throw Error("internal_error", "Failed to serialize XML");
    }
    std::string out(reinterpret_cast<const char*>(mem), static_cast<std::size_t>(size));
    xmlFree(mem);
    return out;
}

std::array<std::uint8_t, 32> deriveHMACKey(const std::array<std::uint8_t, 32>& clepSecret,
                                           const std::uint8_t* nonce, std::size_t nonceSize) {
    return sp800108DeriveKey(clepSecret.data(), clepSecret.size(), kHMACKeyUsage, nonce, nonceSize);
}

std::string serializeEncryptedDataNode(xmlNodePtr encNode) {
    if (!encNode) return {};
    const std::string id = getAttrLocal(encNode, "Id");
    const std::string type = getAttrLocal(encNode, "Type");
    xmlNodePtr encMethod = firstChildElement(encNode, "EncryptionMethod");
    const std::string alg = encMethod ? getAttrLocal(encMethod, "Algorithm") : std::string{};
    xmlNodePtr keyInfo = firstChildElement(encNode, "KeyInfo");
    xmlNodePtr keyNameNode = keyInfo ? firstChildElement(keyInfo, "KeyName") : nullptr;
    const std::string keyName = trim(nodeText(keyNameNode));
    xmlNodePtr cipherData = firstChildElement(encNode, "CipherData");
    xmlNodePtr cipherValueNode = cipherData ? firstChildElement(cipherData, "CipherValue") : nullptr;
    const std::string cipherValue = trim(nodeText(cipherValueNode));
    if (cipherValue.empty()) {
        return {};
    }
    std::string xml = "<EncryptedData";
    if (!id.empty()) xml += " Id=\"" + xmlEscape(id) + "\"";
    xml += " xmlns=\"http://www.w3.org/2001/04/xmlenc#\"";
    if (!type.empty()) xml += " Type=\"" + xmlEscape(type) + "\"";
    xml += "><EncryptionMethod Algorithm=\"" + xmlEscape(alg.empty() ? "http://www.w3.org/2001/04/xmlenc#tripledes-cbc" : alg) + "\"/>";
    xml += "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:KeyName>" +
           xmlEscape(keyName.empty() ? "http://Passport.NET/STS" : keyName) + "</ds:KeyName></ds:KeyInfo>";
    xml += "<CipherData><CipherValue>" + xmlEscape(cipherValue) + "</CipherValue></CipherData></EncryptedData>";
    return xml;
}

std::string decryptSoapEncryptedData(xmlNodePtr encNode,
                                     const std::array<std::uint8_t, 32>& hmacSecret,
                                     const std::map<std::string, std::string>& nonces) {
    xmlNodePtr keyInfo = firstChildElement(encNode, "KeyInfo");
    xmlNodePtr str = keyInfo ? firstChildElement(keyInfo, "SecurityTokenReference") : nullptr;
    xmlNodePtr ref = str ? firstChildElement(str, "Reference") : nullptr;
    const std::string uri = ref ? getAttrLocal(ref, "URI") : std::string{};
    if (uri.size() < 2 || uri[0] != '#') {
        throw Error("invalid_response", "Missing encrypted token reference");
    }
    const auto it = nonces.find(uri.substr(1));
    if (it == nonces.end()) {
        throw Error("invalid_response", "Missing derived key nonce");
    }
    const std::string nonceRaw = decodeBase64(it->second);
    if (nonceRaw.empty()) {
        throw Error("invalid_response", "Invalid derived key nonce");
    }
    const auto key = deriveHMACKey(hmacSecret, reinterpret_cast<const std::uint8_t*>(nonceRaw.data()), nonceRaw.size());
    xmlNodePtr cipherData = firstChildElement(encNode, "CipherData");
    xmlNodePtr cipherValueNode = cipherData ? firstChildElement(cipherData, "CipherValue") : nullptr;
    const std::string cipherRaw = decodeBase64(nodeText(cipherValueNode));
    if (cipherRaw.empty()) {
        throw Error("invalid_response", "Missing encrypted SOAP payload");
    }
    return aes256CBCDecrypt(cipherRaw, key);
}

std::vector<LiveIssuedToken> parseTokenResponses(xmlNodePtr node) {
    std::vector<LiveIssuedToken> out;
    if (!node) return out;
    auto parseOne = [](xmlNodePtr rstr) -> LiveIssuedToken {
        LiveIssuedToken item;
        item.tokenType = trim(nodeText(firstChildElement(rstr, "TokenType")));
        if (xmlNodePtr appliesTo = firstChildElement(rstr, "AppliesTo")) {
            if (xmlNodePtr epr = firstChildElement(appliesTo, "EndpointReference")) {
                item.address = trim(nodeText(firstChildElement(epr, "Address")));
            }
        }
        LiveTimestamp life;
        if (xmlNodePtr lt = firstChildElement(rstr, "Lifetime")) {
            life.created = trim(nodeText(firstChildElement(lt, "Created")));
            life.expires = trim(nodeText(firstChildElement(lt, "Expires")));
        }
        if (xmlNodePtr reqTok = firstChildElement(rstr, "RequestedSecurityToken")) {
            if (xmlNodePtr bst = firstChildElement(reqTok, "BinarySecurityToken")) {
                item.compactValue = trim(nodeText(bst));
            } else if (xmlNodePtr enc = firstChildElement(reqTok, "EncryptedData")) {
                xmlNodePtr ki = firstChildElement(enc, "KeyInfo");
                xmlNodePtr kn = ki ? firstChildElement(ki, "KeyName") : nullptr;
                item.legacy.keyName = trim(nodeText(kn));
                item.legacy.tokenXML = serializeEncryptedDataNode(enc);
                item.legacy.lifetime = life;
            }
        }
        if (xmlNodePtr proof = firstChildElement(rstr, "RequestedProofToken")) {
            item.legacy.binarySecret = trim(nodeText(firstChildElement(proof, "BinarySecret")));
        }
        return item;
    };

    const std::string name = nodeName(node);
    if (name == "RequestSecurityTokenResponse") {
        out.push_back(parseOne(node));
    } else if (name == "RequestSecurityTokenResponseCollection") {
        for (xmlNodePtr child = node->children; child; child = child->next) {
            if (child->type == XML_ELEMENT_NODE && nodeName(child) == "RequestSecurityTokenResponse") {
                out.push_back(parseOne(child));
            }
        }
    }
    return out;
}

Fields liveSOAPHeaders() {
    return {
        {"User-Agent", std::string(kLiveMSAUserAgent)},
        {"Content-Type", "application/soap+xml"},
        {"Accept", "application/soap+xml, application/xml, text/xml"},
        {"Host", "login.live.com"},
    };
}

std::string sanitizeEncryptedFragment(const std::string& xml) {
    XMLDocPtr doc = parseXMLSafe(xml);
    xmlNodePtr root = xmlDocGetRootElement(doc.get());
    if (!root || nodeName(root) != "EncryptedData") {
        throw Error("invalid_request", "Expected EncryptedData token");
    }
    return serializeEncryptedDataNode(root);
}

std::string buildRSTEnvelope(const std::string& usernameXML,
                             const std::string& securityTokensXML,
                             const std::string& hostingApp,
                             const std::string& ssoFlags,
                             const std::string& inlineUX,
                             const std::string& inlineFT,
                             bool includeLicenseVersion,
                             bool useRSA,
                             const std::array<std::uint8_t, 32>& nonce,
                             const std::string& derivedRefURI,
                             const std::vector<std::pair<std::string, bool>>& scopes,
                             std::int64_t now) {
    const std::string created = formatISO8601(now);
    const std::string expires = formatISO8601(now + 300);
    const std::string targetRef = scopes.size() > 1 ? "#RSTS" : "#RST0";

    std::string xml;
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
    xml += "<s:Envelope"
           " xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
           " xmlns:ps=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\""
           " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\""
           " xmlns:saml=\"urn:oasis:names:tc:SAML:1.0:assertion\""
           " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
           " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
           " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
           " xmlns:wssc=\"http://schemas.xmlsoap.org/ws/2005/02/sc\""
           " xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\">";
    xml += "<s:Header>";
    xml += "<wsa:Action s:mustUnderstand=\"1\">http://schemas.xmlsoap.org/ws/2005/02/trust/RST/Issue</wsa:Action>";
    xml += "<wsa:To s:mustUnderstand=\"1\">https://login.live.com:443/RST2.srf</wsa:To>";
    xml += "<wsa:MessageID>" + std::to_string(now) + "</wsa:MessageID>";
    xml += "<ps:AuthInfo xmlns:ps=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\" Id=\"PPAuthInfo\">";
    xml += "<ps:SSOFlags>" + xmlEscape(ssoFlags) + "</ps:SSOFlags>";
    xml += "<ps:HostingApp>" + xmlEscape(hostingApp) + "</ps:HostingApp>";
    xml += "<ps:BinaryVersion>55</ps:BinaryVersion>";
    xml += "<ps:UIVersion>1</ps:UIVersion>";
    xml += "<ps:InlineUX>" + xmlEscape(inlineUX) + "</ps:InlineUX>";
    xml += "<ps:IsAdmin>1</ps:IsAdmin>";
    xml += "<ps:RequestParams>" + std::string(kRequestParams) + "</ps:RequestParams>";
    xml += "<ps:WindowsClientString>" + std::string(kWindowsClientString) + "</ps:WindowsClientString>";
    if (includeLicenseVersion) {
        xml += "<ps:LicenseSignatureKeyVersion>2</ps:LicenseSignatureKeyVersion>";
    }
    xml += "<ps:ClientCapabilities>1</ps:ClientCapabilities>";
    if (!inlineFT.empty()) {
        xml += "<ps:InlineFT>" + xmlEscape(inlineFT) + "</ps:InlineFT>";
    }
    xml += "</ps:AuthInfo>";
    xml += "<wsse:Security>";
    xml += usernameXML;
    xml += securityTokensXML;
    if (!useRSA) {
        const std::string nonceB64 = base64(std::string_view(reinterpret_cast<const char*>(nonce.data()), nonce.size()));
        xml += "<wssc:DerivedKeyToken wsu:Id=\"SignKey\" Algorithm=\"" + std::string(kDerivedAlgo) + "\">";
        xml += "<wsse:RequestedTokenReference>";
        xml += "<wsse:KeyIdentifier ValueType=\"http://docs.oasis-open.org/wss/2004/XX/oasis-2004XX-wss-saml-token-profile-1.0#SAMLAssertionID\"></wsse:KeyIdentifier>";
        xml += "<wsse:Reference URI=\"" + xmlEscape(derivedRefURI) + "\"></wsse:Reference>";
        xml += "</wsse:RequestedTokenReference>";
        xml += "<wssc:Nonce>" + xmlEscape(nonceB64) + "</wssc:Nonce>";
        xml += "</wssc:DerivedKeyToken>";
    }
    xml += "<wsu:Timestamp wsu:Id=\"Timestamp\">";
    xml += "<wsu:Created>" + created + "</wsu:Created>";
    xml += "<wsu:Expires>" + expires + "</wsu:Expires>";
    xml += "</wsu:Timestamp>";
    xml += "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">";
    xml += "<SignedInfo>";
    xml += "<CanonicalizationMethod Algorithm=\"" + std::string(kTransformExcC14N) + "\"></CanonicalizationMethod>";
    xml += "<SignatureMethod Algorithm=\"" + std::string(useRSA ? kSigMethodRSA : kSigMethodHMAC) + "\"></SignatureMethod>";
    for (const std::string_view ref : {std::string_view(targetRef), std::string_view("#Timestamp"), std::string_view("#PPAuthInfo")}) {
        xml += "<Reference URI=\"" + std::string(ref) + "\">";
        xml += "<Transforms><Transform Algorithm=\"" + std::string(kTransformExcC14N) + "\"></Transform></Transforms>";
        xml += "<DigestMethod Algorithm=\"" + std::string(kDigestSHA256) + "\"></DigestMethod>";
        xml += "<DigestValue></DigestValue>";
        xml += "</Reference>";
    }
    xml += "</SignedInfo>";
    xml += "<SignatureValue></SignatureValue>";
    if (!useRSA) {
        xml += "<KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI=\"#SignKey\"></wsse:Reference></wsse:SecurityTokenReference></KeyInfo>";
    }
    xml += "</Signature>";
    xml += "</wsse:Security>";
    xml += "</s:Header>";
    xml += "<s:Body>";
    if (scopes.size() > 1) {
        xml += "<ps:RequestMultipleSecurityTokens Id=\"RSTS\" xmlns:ps=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\">";
    }
    for (std::size_t i = 0; i < scopes.size(); ++i) {
        xml += "<wst:RequestSecurityToken Id=\"RST" + std::to_string(i) + "\">";
        xml += "<wst:RequestType>http://schemas.xmlsoap.org/ws/2005/02/trust/Issue</wst:RequestType>";
        xml += "<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>" +
               xmlEscape(scopes[i].first) + "</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>";
        if (scopes[i].second) {
            xml += "<wsp:PolicyReference URI=\"TOKEN_BROKER\"></wsp:PolicyReference>";
        }
        xml += "</wst:RequestSecurityToken>";
    }
    if (scopes.size() > 1) {
        xml += "</ps:RequestMultipleSecurityTokens>";
    }
    xml += "</s:Body></s:Envelope>";
    return xml;
}

ExchangeOutcome parseRSTResponse(const std::string& xmlText, bool useRSA,
                                 const std::array<std::uint8_t, 32>& hmacSecret) {
    XMLDocPtr doc = parseXMLSafe(xmlText);
    xmlNodePtr root = xmlDocGetRootElement(doc.get());
    if (!root) {
        throw Error("invalid_response", "Empty SOAP response");
    }
    xmlNodePtr header = firstChildElement(root, "Header");
    xmlNodePtr body = firstChildElement(root, "Body");
    if (!header || !body) {
        throw Error("invalid_response", "Malformed SOAP envelope");
    }

    std::map<std::string, std::string> nonces;
    if (xmlNodePtr security = firstChildElement(header, "Security")) {
        for (xmlNodePtr cur = security->children; cur; cur = cur->next) {
            if (cur->type == XML_ELEMENT_NODE && nodeName(cur) == "DerivedKeyToken") {
                const std::string id = getAttrLocal(cur, "Id");
                const std::string nonce = trim(nodeText(firstChildElement(cur, "Nonce")));
                if (!id.empty() && !nonce.empty()) {
                    nonces[id] = nonce;
                }
            }
        }
        // Verify server HMAC XML-DSig when present.
        if (!useRSA) {
            if (xmlNodePtr sig = firstChildElement(security, "Signature")) {
                if (xmlNodePtr keyInfo = firstChildElement(sig, "KeyInfo")) {
                    if (xmlNodePtr str = firstChildElement(keyInfo, "SecurityTokenReference")) {
                        if (xmlNodePtr ref = firstChildElement(str, "Reference")) {
                            const std::string uri = getAttrLocal(ref, "URI");
                            if (uri.size() < 2 || uri[0] != '#') {
                                throw Error("invalid_response", "Invalid response signature reference");
                            }
                            const auto it = nonces.find(uri.substr(1));
                            if (it == nonces.end()) {
                                throw Error("invalid_response", "Missing response signature nonce");
                            }
                            if (!verifyRSTXMLSignature(xmlText, false, hmacSecret, it->second)) {
                                throw Error("invalid_response", "Invalid response signature");
                            }
                        }
                    }
                }
            }
        }
    }

    ExchangeOutcome outcome;
    // Extract psf:pp or decrypt psf:EncryptedPP.
    xmlNodePtr ppNode = firstChildElement(header, "pp");
    XMLDocPtr ppDoc;
    if (!ppNode && !useRSA) {
        if (xmlNodePtr encPP = firstChildElement(header, "EncryptedPP")) {
            if (xmlNodePtr encData = firstChildElement(encPP, "EncryptedData")) {
                const std::string plainPP = decryptSoapEncryptedData(encData, hmacSecret, nonces);
                ppDoc = parseXMLFragmentSafe(plainPP);
                ppNode = firstElementChild(xmlDocGetRootElement(ppDoc.get()));
            }
        }
    }
    if (ppNode) {
        outcome.inlineAuthURL = trim(nodeText(firstChildElement(ppNode, "inlineauthurl")));
        outcome.reqStatus = trim(nodeText(firstChildElement(ppNode, "reqstatus")));
    }

    // Extract body content (decrypting EncryptedData if needed).
    xmlNodePtr content = firstElementChild(body);
    if (!content) {
        throw Error("invalid_response", "Empty SOAP body");
    }
    XMLDocPtr bodyDoc;
    if (nodeName(content) == "EncryptedData") {
        if (useRSA) {
            throw Error("invalid_response", "Unexpected encrypted device response");
        }
        const std::string plainBody = decryptSoapEncryptedData(content, hmacSecret, nonces);
        bodyDoc = parseXMLFragmentSafe(plainBody);
        content = firstElementChild(xmlDocGetRootElement(bodyDoc.get()));
        if (!content) {
            throw Error("invalid_response", "Empty decrypted SOAP body");
        }
    }

    if (nodeName(content) == "Fault") {
        outcome.isFault = true;
        return outcome;
    }
    outcome.tokens = parseTokenResponses(content);
    if (outcome.tokens.empty()) {
        throw Error("invalid_response", "No tokens in SOAP response");
    }
    return outcome;
}

ExchangeOutcome sendRST2(const std::string& unsignedXML, bool useRSA,
                         const std::string& pkcs1DER,
                         const std::array<std::uint8_t, 32>& hmacSecret,
                         const std::array<std::uint8_t, 32>& nonce,
                         const Transport& transport,
                         const Cancelled& cancelled) {
    std::string signedXML = signRSTXML(unsignedXML, useRSA, pkcs1DER, hmacSecret, nonce);
    HTTPRequest request{"POST", std::string(kRST2URL), liveSOAPHeaders(), std::move(signedXML), cancelled};
    auto response = transport(request);
    wipe(request.body);
    if (response.status == 429 || response.status >= 500) {
        throw Error("service_unavailable", "Microsoft authentication service is unavailable", response.status);
    }
    if (response.status != 200 && response.body.empty()) {
        throw Error("service_unavailable", "Microsoft authentication request failed", response.status);
    }
    auto outcome = parseRSTResponse(response.body, useRSA, hmacSecret);
    wipe(response.body);
    return outcome;
}

std::string buildDeviceAddXML(const std::string& username, const std::string& password) {
    std::string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
    xml += "<DeviceAddRequest>";
    xml += "<ClientInfo name=\"IDCRL\" version=\"1.0\"><BinaryVersion>55</BinaryVersion></ClientInfo>";
    xml += "<Authentication><Membername>" + xmlEscape(username) + "</Membername><Password>" +
           xmlEscape(password) + "</Password></Authentication>";
    xml += "<DeviceInfo Id=\"DeviceInfo\">";
    for (const auto& component : probeProvisionComponents()) {
        xml += "<Component name=\"" + std::to_string(component.name) + "\"";
        if (component.error) {
            xml += " error=\"" + xmlEscape(*component.error) + "\"/>";
        } else {
            xml += ">" + xmlEscape(component.value.value_or("")) + "</Component>";
        }
    }
    xml += "</DeviceInfo></DeviceAddRequest>";
    return xml;
}

DeviceRecord provisionDevice(const Transport& transport, const Cancelled& cancelled) {
    DeviceRecord device;
    device.username = "02" + randomAlphanumeric(14);
    device.password = randomAlphanumeric(20);
    std::string xml = buildDeviceAddXML(device.username, device.password);
    HTTPRequest request{"POST", std::string(kDeviceAddURL), liveSOAPHeaders(), std::move(xml), cancelled};
    auto response = transport(request);
    wipe(request.body);
    if (response.status != 200) {
        wipe(device.password);
        throw Error("service_unavailable", "Device registration failed", response.status);
    }
    XMLDocPtr doc = parseXMLSafe(response.body);
    wipe(response.body);
    xmlNodePtr root = xmlDocGetRootElement(doc.get());
    if (!root || nodeName(root) != "DeviceAddResponse") {
        throw Error("invalid_response", "Invalid device registration response");
    }
    std::string success = getAttrLocal(root, "Success");
    std::transform(success.begin(), success.end(), success.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    if (success != "true") {
        throw Error("authorization_rejected", "Microsoft refused device registration");
    }
    device.puid = trim(nodeText(firstChildElement(root, "puid")));
    device.hwid = trim(nodeText(firstChildElement(root, "HWDeviceID")));
    if (xmlNodePtr license = firstChildElement(root, "License")) {
        device.splicense = trim(nodeText(firstChildElement(license, "SPLicenseBlock")));
        if (xmlNodePtr binding = firstChildElement(license, "Binding")) {
            device.deviceID = trim(nodeText(firstChildElement(binding, "DeviceID")));
        }
    }
    if (device.splicense.empty()) {
        throw Error("invalid_response", "Missing device license");
    }
    return device;
}

LegacyToken authenticateDevice(const DeviceRecord& device, const Transport& transport,
                               const Clock& clock, const Cancelled& cancelled) {
    const SPLicenseData parsed = parseSPLicenseBase64(device.splicense);
    if (!parsed.clepSignState) {
        throw Error("invalid_response", "Missing device signing state");
    }
    const auto rsaBlob = decryptClepSignStateRSA(*parsed.clepSignState);
    std::string pkcs1DER = bcryptRSAPrivateToPKCS1DER(rsaBlob.data(), rsaBlob.size());
    std::array<std::uint8_t, 32> zero{};
    const std::string usernameXML =
        "<wsse:UsernameToken wsu:Id=\"devicesoftware\"><wsse:Username>" +
        xmlEscape(device.username) + "</wsse:Username></wsse:UsernameToken>";
    const std::string unsignedXML = buildRSTEnvelope(
        usernameXML, {}, std::string(kAuthInfoHostingDefault), {}, "TokenBroker", {},
        true, true, zero, {}, {{std::string(kPassportTBScope), false}}, clock());
    ExchangeOutcome outcome;
    try {
        outcome = sendRST2(unsignedXML, true, pkcs1DER, zero, zero, transport, cancelled);
    } catch (...) {
        wipe(pkcs1DER);
        throw;
    }
    wipe(pkcs1DER);
    if (outcome.isFault || outcome.tokens.empty() || outcome.tokens.front().legacy.tokenXML.empty() ||
        outcome.tokens.front().legacy.binarySecret.empty()) {
        throw Error("authorization_rejected", "Device authentication failed");
    }
    return std::move(outcome.tokens.front().legacy);
}

std::array<std::uint8_t, 32> deviceHMACSecret(const LegacyToken& deviceToken) {
    if (deviceToken.binarySecret.empty()) {
        throw Error("invalid_response", "Missing device proof secret");
    }
    return decryptClepHmacSecret(deviceToken.binarySecret);
}

std::string buildCompactFromToken(const LiveIssuedToken& token, bool prefixDelegated) {
    if (token.compactValue.empty()) {
        throw Error("invalid_response", "Expected a compact ticket");
    }
    if (prefixDelegated && token.tokenType == "urn:passport:delegationcompact") {
        return "d=" + token.compactValue;
    }
    return token.compactValue;
}

}  // namespace

JSON LegacyToken::toJSON() const {
    return {
        {"keyName", keyName},
        {"token", tokenXML},
        {"binarySecret", binarySecret},
        {"created", lifetime.created},
        {"expires", lifetime.expires},
    };
}

LegacyToken LegacyToken::fromJSON(const JSON& value) {
    LegacyToken token;
    token.keyName = stringField(value, "keyName");
    token.tokenXML = stringField(value, "token");
    token.binarySecret = stringField(value, "binarySecret");
    token.lifetime.created = stringField(value, "created");
    token.lifetime.expires = stringField(value, "expires");
    return token;
}

bool LegacyToken::expiringWithin(std::int64_t now, std::int64_t marginSeconds) const {
    const std::int64_t exp = parseISO8601(lifetime.expires);
    if (exp <= 0) return false;
    return exp < now + marginSeconds;
}

JSON DeviceRecord::toJSON() const {
    return {
        {"puid", puid},
        {"hwid", hwid},
        {"deviceID", deviceID},
        {"splicense", splicense},
        {"username", username},
        {"password", password},
    };
}

DeviceRecord DeviceRecord::fromJSON(const JSON& value) {
    DeviceRecord dev;
    dev.puid = stringField(value, "puid");
    dev.hwid = stringField(value, "hwid");
    dev.deviceID = stringField(value, "deviceID");
    dev.splicense = stringField(value, "splicense");
    dev.username = stringField(value, "username");
    dev.password = stringField(value, "password");
    return dev;
}

DAProperty DAProperty::fromJSON(const JSON& value) {
    DAProperty da;
    da.daToken = stringField(value, "sDAToken");
    da.daSessionKey = stringField(value, "sDASessionKey");
    da.daStartTime = stringField(value, "sDAStartTime");
    da.daExpires = stringField(value, "sDAExpires");
    da.stsInlineFlowToken = stringField(value, "sSTSInlineFlowToken");
    da.username = stringField(value, "sSigninName");
    da.puid = stringField(value, "K");
    if (da.daToken.empty() || da.username.empty() || da.puid.empty()) {
        throw Error("invalid_request", "Missing Microsoft sign-in fields");
    }
    return da;
}

std::array<std::uint8_t, 32> sp800108DeriveKey(const std::uint8_t* key, std::size_t keySize,
                                              std::string_view label, const std::uint8_t* context,
                                              std::size_t contextSize) {
    std::string input;
    input.resize(4 + label.size() + 1 + contextSize + 4);
    std::size_t offset = 4;  // counter written per block
    if (!label.empty()) {
        std::memcpy(input.data() + offset, label.data(), label.size());
        offset += label.size();
    }
    input[offset++] = 0;  // separator byte
    if (contextSize > 0 && context) {
        std::memcpy(input.data() + offset, context, contextSize);
        offset += contextSize;
    }
    // key_bit_length = 256 (0x00000100 big-endian)
    input[offset++] = 0x00;
    input[offset++] = 0x00;
    input[offset++] = 0x01;
    input[offset++] = 0x00;

    // Counter = 1 (big-endian) produces 32 bytes directly from HMAC-SHA256.
    input[0] = 0x00;
    input[1] = 0x00;
    input[2] = 0x00;
    input[3] = 0x01;

    const std::string keyView(reinterpret_cast<const char*>(key), keySize);
    const std::string mac = hmacSHA256(keyView, input);
    std::array<std::uint8_t, 32> derived{};
    std::memcpy(derived.data(), mac.data(), derived.size());
    return derived;
}

std::string aes256CBCDecrypt(std::string_view cipherValue, const std::array<std::uint8_t, 32>& key) {
    if (cipherValue.size() < 16) {
        throw Error("invalid_response", "Encrypted payload is missing IV");
    }
    const auto* iv = reinterpret_cast<const std::uint8_t*>(cipherValue.data());
    const auto* encrypted = iv + 16;
    const std::size_t encLen = cipherValue.size() - 16;
    if (encLen == 0 || encLen % kCCBlockSizeAES128 != 0) {
        throw Error("invalid_response", "Invalid encrypted payload length");
    }
    std::string out(encLen, '\0');
    std::size_t moved = 0;
    const CCCryptorStatus status = CCCrypt(
        kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
        key.data(), key.size(), iv,
        encrypted, encLen, out.data(), out.size(), &moved);
    if (status != kCCSuccess) {
        wipe(out);
        throw Error("invalid_response", "Failed to decrypt SOAP payload");
    }
    out.resize(moved);
    return out;
}

std::string aes256CBCEncrypt(std::string_view plaintext, const std::array<std::uint8_t, 32>& key,
                             const std::array<std::uint8_t, 16>& iv) {
    std::string out(16 + plaintext.size() + kCCBlockSizeAES128, '\0');
    std::memcpy(out.data(), iv.data(), 16);
    std::size_t moved = 0;
    const CCCryptorStatus status = CCCrypt(
        kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
        key.data(), key.size(), iv.data(),
        plaintext.data(), plaintext.size(), out.data() + 16, out.size() - 16, &moved);
    if (status != kCCSuccess) {
        wipe(out);
        throw Error("internal_error", "Failed to encrypt SOAP payload");
    }
    out.resize(16 + moved);
    return out;
}

std::string signRSTXML(const std::string& xml, bool useRSA, const std::string& pkcs1DER,
                       const std::array<std::uint8_t, 32>& hmacSecret,
                       const std::array<std::uint8_t, 32>& nonce) {
    XMLDocPtr initialDoc = parseXMLSafe(xml);
    // Match Xodus utils.rs: canonicalize whole document first so signatures operate on stable exc-c14n form.
    const std::string minXML = canonicalizeSubtree(initialDoc.get(), nullptr);
    XMLDocPtr doc = parseXMLSafe(minXML);
    xmlNodePtr root = xmlDocGetRootElement(doc.get());
    xmlNodePtr sigNode = findDescendant(root, "Signature");
    xmlNodePtr signedInfo = sigNode ? firstChildElement(sigNode, "SignedInfo") : nullptr;
    xmlNodePtr sigValue = sigNode ? firstChildElement(sigNode, "SignatureValue") : nullptr;
    if (!sigNode || !signedInfo || !sigValue) {
        throw Error("internal_error", "Missing XML signature template");
    }

    for (xmlNodePtr cur = signedInfo->children; cur; cur = cur->next) {
        if (cur->type != XML_ELEMENT_NODE || nodeName(cur) != "Reference") continue;
        const std::string uri = getAttrLocal(cur, "URI");
        if (uri.size() < 2 || uri[0] != '#') {
            throw Error("internal_error", "Invalid signature reference URI");
        }
        xmlNodePtr target = findById(root, uri.substr(1));
        if (!target) {
            throw Error("internal_error", "Signature target element not found");
        }
        const std::string c14nTarget = canonicalizeSubtree(doc.get(), target);
        const std::string digestB64 = base64(sha256(c14nTarget));
        xmlNodePtr digestVal = firstChildElement(cur, "DigestValue");
        if (!digestVal) {
            throw Error("internal_error", "Missing DigestValue node");
        }
        setElementText(digestVal, digestB64);
    }

    const std::string c14nSignedInfo = canonicalizeSubtree(doc.get(), signedInfo);
    std::string signatureBytes;
    if (useRSA) {
        signatureBytes = signRSASHA256PKCS1DER(pkcs1DER, c14nSignedInfo);
    } else {
        const auto derived = deriveHMACKey(hmacSecret, nonce.data(), nonce.size());
        const std::string keyView(reinterpret_cast<const char*>(derived.data()), derived.size());
        signatureBytes = hmacSHA256(keyView, c14nSignedInfo);
    }
    setElementText(sigValue, base64(signatureBytes));
    return dumpDocUTF8(doc.get());
}

bool verifyRSTXMLSignature(const std::string& xml, bool useRSA,
                           const std::array<std::uint8_t, 32>& hmacSecret,
                           const std::string& nonceBase64) {
    if (useRSA) {
        return false;
    }
    const std::string nonceRaw = decodeBase64(nonceBase64);
    if (nonceRaw.empty()) {
        return false;
    }
    XMLDocPtr doc;
    try {
        doc = parseXMLSafe(xml);
    } catch (...) {
        return false;
    }
    xmlNodePtr root = xmlDocGetRootElement(doc.get());
    xmlNodePtr sigNode = findDescendant(root, "Signature");
    xmlNodePtr signedInfo = sigNode ? firstChildElement(sigNode, "SignedInfo") : nullptr;
    xmlNodePtr sigValue = sigNode ? firstChildElement(sigNode, "SignatureValue") : nullptr;
    if (!sigNode || !signedInfo || !sigValue) {
        return false;
    }

    for (xmlNodePtr cur = signedInfo->children; cur; cur = cur->next) {
        if (cur->type != XML_ELEMENT_NODE || nodeName(cur) != "Reference") continue;
        const std::string uri = getAttrLocal(cur, "URI");
        if (uri.size() < 2 || uri[0] != '#') return false;
        xmlNodePtr target = findById(root, uri.substr(1));
        xmlNodePtr digestVal = firstChildElement(cur, "DigestValue");
        if (!target || !digestVal) return false;
        std::string c14nTarget;
        try {
            c14nTarget = canonicalizeSubtree(doc.get(), target);
        } catch (...) {
            return false;
        }
        const std::string expected = base64(sha256(c14nTarget));
        const std::string actual = trim(nodeText(digestVal));
        if (!equalSecrets(expected, actual)) return false;
    }

    std::string c14nSignedInfo;
    try {
        c14nSignedInfo = canonicalizeSubtree(doc.get(), signedInfo);
    } catch (...) {
        return false;
    }
    const auto derived = deriveHMACKey(
        hmacSecret, reinterpret_cast<const std::uint8_t*>(nonceRaw.data()), nonceRaw.size());
    const std::string keyView(reinterpret_cast<const char*>(derived.data()), derived.size());
    const std::string expectedSig = base64(hmacSHA256(keyView, c14nSignedInfo));
    const std::string actualSig = trim(nodeText(sigValue));
    return equalSecrets(expectedSig, actualSig);
}

std::string tokenBrokerLoginURL(std::string_view market) {
    return "https://login.live.com/ppsecure/InlineLogin.srf?id=80604&scid=3&mkt=" +
           percentEncode(market) + "&Platform=Windows10&clientid=" +
           std::string(kTokenBrokerClientID) + "&hosted=1";
}

JSON tokenBrokerLoginHeaders() {
    return {
        {"cxh-capabilities", R"({"PrivatePropertyBag":1,"PasswordlessConnect":1,"PreferAssociate":1,"ChromelessUI":0})"},
        {"cxh-correlationId", randomUUID(false)},
        {"cxh-msaBinaryVersion", "55"},
        {"cxh-identityClientBinaryVersion", "3"},
        {"cxh-osVersionInfo", R"({"platformId":2,"majorVersion":10,"minorVersion":0,"buildNumber":26100})"},
        {"cxh-platform", "CloudExperienceHost.Platform.DESKTOP"},
        {"cxh-protocol", "TokenBroker"},
        {"cxh-source", "TokenBroker"},
        {"hostApp", "CloudExperienceHost"},
    };
}

bool isAllowedInlineAuthURL(std::string_view url) {
    if (url.size() > 4096 || url.rfind("https://", 0) != 0) {
        return false;
    }
    for (const unsigned char ch : url) {
        if (ch <= 32 || ch >= 127) return false;
    }
    const std::size_t authStart = 8;
    const std::size_t authEnd = url.find_first_of("/?#", authStart);
    const std::string_view authority = authEnd == url.npos ? url.substr(authStart) : url.substr(authStart, authEnd - authStart);
    if (authority.empty() || authority.find('@') != authority.npos || authority.find(':') != authority.npos) {
        return false;
    }
    std::string host(authority);
    std::transform(host.begin(), host.end(), host.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    auto endsWith = [&](std::string_view suffix) {
        return host.size() > suffix.size() && host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    return host == "login.live.com" || host == "account.live.com" || host == "login.microsoftonline.com" ||
           endsWith(".live.com") || endsWith(".microsoftonline.com");
}

LegacyToken ensureDeviceToken(CredentialStore& store, const Transport& transport, const Clock& clock,
                              const Cancelled& cancelled, bool forceReauth) {
    const std::int64_t now = clock();
    std::optional<DeviceRecord> device;
    if (auto rawDevice = store.load(std::string(kDeviceCredentialKey))) {
        const auto parsed = JSON::parse(*rawDevice, nullptr, false);
        wipe(*rawDevice);
        if (parsed.is_object()) {
            DeviceRecord candidate = DeviceRecord::fromJSON(parsed);
            if (!candidate.username.empty() && !candidate.splicense.empty()) {
                device = std::move(candidate);
            }
        }
    }

    if (!forceReauth && device) {
        if (auto rawToken = store.load(std::string(kDeviceTokenKey))) {
            const auto parsed = JSON::parse(*rawToken, nullptr, false);
            wipe(*rawToken);
            if (parsed.is_object()) {
                LegacyToken token = LegacyToken::fromJSON(parsed);
                if (!token.tokenXML.empty() && !token.binarySecret.empty() &&
                    !token.expiringWithin(now, kDeviceRenewalMargin)) {
                    return token;
                }
            }
        }
    }

    if (!device) {
        device = provisionDevice(transport, cancelled);
        std::string serialized = device->toJSON().dump();
        try {
            store.save(std::string(kDeviceCredentialKey), serialized);
        } catch (...) {
            wipe(serialized);
            throw;
        }
        wipe(serialized);
    }

    LegacyToken token = authenticateDevice(*device, transport, clock, cancelled);
    std::string serialized = token.toJSON().dump();
    try {
        store.save(std::string(kDeviceTokenKey), serialized);
    } catch (...) {
        wipe(serialized);
        throw;
    }
    wipe(serialized);
    return token;
}

ExchangeOutcome exchangeDeviceToken(const LegacyToken& deviceToken, std::string_view hostingApp,
                                    std::string_view scope, bool tokenBrokerPolicy,
                                    const Transport& transport, const Clock& clock,
                                    const Cancelled& cancelled) {
    const auto hmacSecret = deviceHMACSecret(deviceToken);
    const std::string rawNonce = randomBytes(32);
    std::array<std::uint8_t, 32> nonce{};
    std::memcpy(nonce.data(), rawNonce.data(), nonce.size());
    const std::string secXML = sanitizeEncryptedFragment(deviceToken.tokenXML);
    const std::string unsignedXML = buildRSTEnvelope(
        {}, secXML, std::string(hostingApp), "SsoRestr", "TokenBroker", {},
        true, false, nonce, "#devicesoftware", {{std::string(scope), tokenBrokerPolicy}}, clock());
    return sendRST2(unsignedXML, false, {}, hmacSecret, nonce, transport, cancelled);
}

ExchangeOutcome exchangeUserToken(const LegacyToken& userToken, const std::string& username,
                                  const LegacyToken& deviceToken, const std::string& inlineFT,
                                  const std::string& inlineUX, std::string_view hostingApp,
                                  const std::vector<std::pair<std::string, bool>>& scopes,
                                  const Transport& transport, const Clock& clock,
                                  const Cancelled& cancelled) {
    const auto hmacSecret = deviceHMACSecret(deviceToken);
    const std::string rawNonce = randomBytes(32);
    std::array<std::uint8_t, 32> nonce{};
    std::memcpy(nonce.data(), rawNonce.data(), nonce.size());
    const std::string usernameXML =
        "<wsse:UsernameToken wsu:Id=\"user\"><wsse:UsernameHint>" +
        xmlEscape(username) + "</wsse:UsernameHint><wsse:LoginOption>1</wsse:LoginOption></wsse:UsernameToken>";
    const std::string userEnc = sanitizeEncryptedFragment(userToken.tokenXML);
    const std::string secXML = userEnc +
        "<wsse:BinarySecurityToken id=\"DeviceDAToken\" ValueType=\"urn:liveid:device\">" +
        xmlEscape(deviceToken.tokenXML) + "</wsse:BinarySecurityToken>";
    const std::string unsignedXML = buildRSTEnvelope(
        usernameXML, secXML, std::string(hostingApp), "SsoRestr",
        inlineUX.empty() ? "TokenBroker" : inlineUX, inlineFT,
        false, false, nonce, "#DeviceDAToken", scopes, clock());
    return sendRST2(unsignedXML, false, {}, hmacSecret, nonce, transport, cancelled);
}

std::pair<std::string, std::string> requestXboxLiveTicket(const LegacyToken& userToken,
                                                          const std::string& username,
                                                          const LegacyToken& deviceToken,
                                                          const Transport& transport,
                                                          const Clock& clock,
                                                          const Cancelled& cancelled) {
    auto outcome = exchangeUserToken(
        userToken, username, deviceToken, {}, "Silent", kTokenBrokerClientID,
        {{std::string(kXboxLiveScope), true}}, transport, clock, cancelled);
    if (outcome.isFault || outcome.tokens.empty()) {
        throw Error("session_expired", "The Microsoft session expired");
    }
    const auto& token = outcome.tokens.front();
    return {buildCompactFromToken(token, false), buildCompactFromToken(token, true)};
}

StoreTickets requestStoreTickets(const LegacyToken& userToken, const std::string& username,
                                 const std::string& puid, const LegacyToken& deviceToken,
                                 const Transport& transport, const Clock& clock,
                                 const Cancelled& cancelled) {
    const std::string scope = "scope=service::www.microsoft.com::mbi_ssl&uaid=" +
                              randomUUID(true) + "&clientid=" + std::string(kStoreHostingApp);
    auto devOutcome = exchangeDeviceToken(deviceToken, kStoreHostingApp, scope, true, transport, clock, cancelled);
    if (devOutcome.isFault || devOutcome.tokens.empty()) {
        throw Error("service_unavailable", "Failed to obtain Microsoft Store device ticket");
    }
    auto userOutcome = exchangeUserToken(
        userToken, username, deviceToken, {}, "Silent", kStoreHostingApp,
        {{scope, true}}, transport, clock, cancelled);
    if (userOutcome.isFault || userOutcome.tokens.empty()) {
        throw Error("session_expired", "The Microsoft session expired");
    }
    // Store services require raw compact tickets without "d=" prefix (Xodus #256 / Launchme tokens.rs).
    return {
        buildCompactFromToken(devOutcome.tokens.front(), false),
        buildCompactFromToken(userOutcome.tokens.front(), false),
        puid,
    };
}

}  // namespace ready::xbox
