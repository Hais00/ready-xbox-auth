// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus crates/xodus/src/bcrypt.rs, commit 75c6fe755b245cfdb31086697c0d188e855c969a.
// Copyright (C) the Xodus contributors. Modified in 2026 for Ready: self-contained unsigned BigInt
// computes RSA CRT components and encodes PKCS#1 RSAPrivateKey DER for Security.framework.
#include <ready/xbox/LiveAuth.hpp>

#include "CoreFoundation.hpp"

#include <Security/Security.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace ready::xbox {
namespace {

std::uint32_t readLE32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

// Minimal unsigned arbitrary-precision integer in base 2^32 (little-endian limbs).
struct BigUInt {
    std::vector<std::uint32_t> limbs;

    void trim() {
        while (!limbs.empty() && limbs.back() == 0) {
            limbs.pop_back();
        }
    }

    bool isZero() const { return limbs.empty(); }
    bool isOne() const { return limbs.size() == 1 && limbs[0] == 1; }

    static BigUInt fromU32(std::uint32_t v) {
        BigUInt r;
        if (v != 0) r.limbs.push_back(v);
        return r;
    }

    static BigUInt fromBE(const std::uint8_t* data, std::size_t size) {
        BigUInt r;
        std::size_t end = size;
        while (end > 0) {
            const std::size_t take = std::min<std::size_t>(4, end);
            const std::size_t start = end - take;
            std::uint32_t word = 0;
            for (std::size_t i = start; i < end; ++i) {
                word = (word << 8) | data[i];
            }
            r.limbs.push_back(word);
            end = start;
        }
        r.trim();
        return r;
    }

    std::vector<std::uint8_t> toBE() const {
        if (isZero()) {
            return {0};
        }
        std::vector<std::uint8_t> out;
        out.reserve(limbs.size() * 4);
        bool started = false;
        for (std::size_t i = limbs.size(); i-- > 0;) {
            const std::uint32_t w = limbs[i];
            for (int shift = 24; shift >= 0; shift -= 8) {
                const auto b = static_cast<std::uint8_t>((w >> shift) & 0xffu);
                if (started || b != 0) {
                    started = true;
                    out.push_back(b);
                }
            }
        }
        return out.empty() ? std::vector<std::uint8_t>{0} : out;
    }

    std::size_t bitLength() const {
        if (isZero()) return 0;
        const std::uint32_t top = limbs.back();
        std::size_t bits = (limbs.size() - 1) * 32;
        std::uint32_t v = top;
        while (v != 0) {
            ++bits;
            v >>= 1;
        }
        return bits;
    }

    bool bit(std::size_t index) const {
        const std::size_t word = index / 32;
        if (word >= limbs.size()) return false;
        return ((limbs[word] >> (index % 32)) & 1u) != 0;
    }

    void setBit(std::size_t index) {
        const std::size_t word = index / 32;
        if (word >= limbs.size()) limbs.resize(word + 1, 0);
        limbs[word] |= (1u << (index % 32));
    }

    static int compare(const BigUInt& a, const BigUInt& b) {
        if (a.limbs.size() != b.limbs.size()) {
            return a.limbs.size() < b.limbs.size() ? -1 : 1;
        }
        for (std::size_t i = a.limbs.size(); i-- > 0;) {
            if (a.limbs[i] != b.limbs[i]) {
                return a.limbs[i] < b.limbs[i] ? -1 : 1;
            }
        }
        return 0;
    }

    static BigUInt add(const BigUInt& a, const BigUInt& b) {
        BigUInt r;
        const std::size_t n = std::max(a.limbs.size(), b.limbs.size());
        r.limbs.reserve(n + 1);
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i < n || carry != 0; ++i) {
            const std::uint64_t av = i < a.limbs.size() ? a.limbs[i] : 0;
            const std::uint64_t bv = i < b.limbs.size() ? b.limbs[i] : 0;
            const std::uint64_t sum = av + bv + carry;
            r.limbs.push_back(static_cast<std::uint32_t>(sum));
            carry = sum >> 32;
        }
        r.trim();
        return r;
    }

    static BigUInt sub(const BigUInt& a, const BigUInt& b) {
        if (compare(a, b) < 0) {
            throw Error("invalid_response", "Invalid RSA parameters");
        }
        BigUInt r;
        r.limbs.resize(a.limbs.size(), 0);
        std::int64_t borrow = 0;
        for (std::size_t i = 0; i < a.limbs.size(); ++i) {
            const std::int64_t av = static_cast<std::int64_t>(a.limbs[i]);
            const std::int64_t bv = i < b.limbs.size() ? static_cast<std::int64_t>(b.limbs[i]) : 0;
            std::int64_t diff = av - bv - borrow;
            if (diff < 0) {
                diff += (1LL << 32);
                borrow = 1;
            } else {
                borrow = 0;
            }
            r.limbs[i] = static_cast<std::uint32_t>(diff);
        }
        r.trim();
        return r;
    }

    static BigUInt mul(const BigUInt& a, const BigUInt& b) {
        if (a.isZero() || b.isZero()) return {};
        BigUInt r;
        r.limbs.assign(a.limbs.size() + b.limbs.size(), 0);
        for (std::size_t i = 0; i < a.limbs.size(); ++i) {
            std::uint64_t carry = 0;
            for (std::size_t j = 0; j < b.limbs.size() || carry != 0; ++j) {
                const std::uint64_t bj = j < b.limbs.size() ? b.limbs[j] : 0;
                const std::uint64_t cur =
                    r.limbs[i + j] + static_cast<std::uint64_t>(a.limbs[i]) * bj + carry;
                r.limbs[i + j] = static_cast<std::uint32_t>(cur);
                carry = cur >> 32;
            }
        }
        r.trim();
        return r;
    }

    static std::pair<BigUInt, BigUInt> divMod(const BigUInt& a, const BigUInt& b) {
        if (b.isZero()) {
            throw Error("invalid_response", "Invalid RSA divisor");
        }
        if (compare(a, b) < 0) {
            return {{}, a};
        }
        BigUInt q;
        BigUInt r;
        const std::size_t bits = a.bitLength();
        for (std::size_t i = bits; i-- > 0;) {
            // r = (r << 1) | a.bit(i)
            std::uint32_t carry = a.bit(i) ? 1u : 0u;
            for (auto& limb : r.limbs) {
                const std::uint32_t nextCarry = limb >> 31;
                limb = (limb << 1) | carry;
                carry = nextCarry;
            }
            if (carry != 0) r.limbs.push_back(carry);
            r.trim();
            if (compare(r, b) >= 0) {
                r = sub(r, b);
                q.setBit(i);
            }
        }
        q.trim();
        return {q, r};
    }

    // Extended Euclidean algorithm returning a^-1 mod m (throws if not invertible).
    static BigUInt modInv(const BigUInt& a, const BigUInt& m) {
        if (m.isZero() || m.isOne()) {
            throw Error("invalid_response", "Invalid RSA modulus");
        }
        struct Signed {
            bool neg = false;
            BigUInt mag;
        };
        auto addSigned = [](const Signed& x, const Signed& y) -> Signed {
            if (x.neg == y.neg) {
                return {x.neg, add(x.mag, y.mag)};
            }
            const int cmp = compare(x.mag, y.mag);
            if (cmp == 0) return {false, {}};
            if (cmp > 0) return {x.neg, sub(x.mag, y.mag)};
            return {y.neg, sub(y.mag, x.mag)};
        };
        auto subSigned = [&](const Signed& x, const Signed& y) -> Signed {
            Signed ny = y;
            if (!ny.mag.isZero()) ny.neg = !ny.neg;
            return addSigned(x, ny);
        };

        Signed t{false, {}};
        Signed newT{false, fromU32(1)};
        BigUInt r = m;
        BigUInt newR = divMod(a, m).second;

        while (!newR.isZero()) {
            const auto [q, rem] = divMod(r, newR);
            const Signed qt{newT.neg, mul(q, newT.mag)};
            const Signed nextT = subSigned(t, qt);
            t = newT;
            newT = nextT;
            r = newR;
            newR = rem;
        }
        if (!r.isOne()) {
            throw Error("invalid_response", "RSA exponent not invertible");
        }
        if (t.neg) {
            const BigUInt rem = divMod(t.mag, m).second;
            return rem.isZero() ? rem : sub(m, rem);
        }
        return divMod(t.mag, m).second;
    }
};

void appendDERLength(std::string& out, std::size_t len) {
    if (len < 128) {
        out.push_back(static_cast<char>(len));
        return;
    }
    std::uint8_t buf[8]{};
    std::size_t count = 0;
    std::size_t v = len;
    while (v != 0) {
        buf[count++] = static_cast<std::uint8_t>(v & 0xffu);
        v >>= 8;
    }
    out.push_back(static_cast<char>(0x80u | count));
    for (std::size_t i = count; i-- > 0;) {
        out.push_back(static_cast<char>(buf[i]));
    }
}

void appendDERInteger(std::string& out, const std::vector<std::uint8_t>& be) {
    out.push_back(0x02);
    const bool needPad = !be.empty() && (be[0] & 0x80u) != 0;
    appendDERLength(out, be.size() + (needPad ? 1 : 0));
    if (needPad) out.push_back(0x00);
    out.append(reinterpret_cast<const char*>(be.data()), be.size());
}

std::string encodePKCS1DER(const BigUInt& n, const BigUInt& e, const BigUInt& d,
                           const BigUInt& p, const BigUInt& q, const BigUInt& dP,
                           const BigUInt& dQ, const BigUInt& qInv) {
    std::string body;
    appendDERInteger(body, {0});  // version = 0
    appendDERInteger(body, n.toBE());
    appendDERInteger(body, e.toBE());
    appendDERInteger(body, d.toBE());
    appendDERInteger(body, p.toBE());
    appendDERInteger(body, q.toBE());
    appendDERInteger(body, dP.toBE());
    appendDERInteger(body, dQ.toBE());
    appendDERInteger(body, qInv.toBE());

    std::string seq;
    seq.push_back(0x30);
    appendDERLength(seq, body.size());
    seq.append(body);
    return seq;
}

}  // namespace

std::string bcryptRSAPrivateToPKCS1DER(const std::uint8_t* data, std::size_t size) {
    if (!data || size < 24) {
        throw Error("invalid_response", "Invalid BCrypt RSA blob");
    }
    const std::uint32_t magic = readLE32(data);
    const std::uint32_t cbPubExp = readLE32(data + 8);
    const std::uint32_t cbModulus = readLE32(data + 12);
    const std::uint32_t cbPrime1 = readLE32(data + 16);
    const std::uint32_t cbPrime2 = readLE32(data + 20);

    constexpr std::uint32_t kRSA2 = 0x32415352u;  // "RSA2"
    constexpr std::uint32_t kRSA3 = 0x33415352u;  // "RSA3"
    if (cbPubExp == 0 || cbModulus == 0 || cbPrime1 == 0 || cbPrime2 == 0) {
        throw Error("invalid_response", "Empty BCrypt RSA field");
    }

    std::size_t offset = 24;
    auto take = [&](std::size_t len) -> const std::uint8_t* {
        if (len > size - offset) {
            throw Error("invalid_response", "Truncated BCrypt RSA blob");
        }
        const std::uint8_t* ptr = data + offset;
        offset += len;
        return ptr;
    };

    if (magic == kRSA2) {
        const BigUInt e = BigUInt::fromBE(take(cbPubExp), cbPubExp);
        take(cbModulus);  // modulus recomputed from p * q to match Xodus bcrypt.rs
        const BigUInt p = BigUInt::fromBE(take(cbPrime1), cbPrime1);
        const BigUInt q = BigUInt::fromBE(take(cbPrime2), cbPrime2);
        const BigUInt one = BigUInt::fromU32(1);
        if (BigUInt::compare(p, one) <= 0 || BigUInt::compare(q, one) <= 0 || e.isZero()) {
            throw Error("invalid_response", "Invalid RSA primes");
        }
        const BigUInt n = BigUInt::mul(p, q);
        const BigUInt p1 = BigUInt::sub(p, one);
        const BigUInt q1 = BigUInt::sub(q, one);
        const BigUInt phi = BigUInt::mul(p1, q1);
        const BigUInt d = BigUInt::modInv(e, phi);
        const BigUInt dP = BigUInt::divMod(d, p1).second;
        const BigUInt dQ = BigUInt::divMod(d, q1).second;
        const BigUInt qInv = BigUInt::modInv(q, p);
        return encodePKCS1DER(n, e, d, p, q, dP, dQ, qInv);
    }

    if (magic == kRSA3) {
        const BigUInt e = BigUInt::fromBE(take(cbPubExp), cbPubExp);
        const BigUInt n = BigUInt::fromBE(take(cbModulus), cbModulus);
        const BigUInt p = BigUInt::fromBE(take(cbPrime1), cbPrime1);
        const BigUInt q = BigUInt::fromBE(take(cbPrime2), cbPrime2);
        const BigUInt dP = BigUInt::fromBE(take(cbPrime1), cbPrime1);
        const BigUInt dQ = BigUInt::fromBE(take(cbPrime2), cbPrime2);
        const BigUInt qInv = BigUInt::fromBE(take(cbPrime1), cbPrime1);
        const BigUInt d = BigUInt::fromBE(take(cbModulus), cbModulus);
        return encodePKCS1DER(n, e, d, p, q, dP, dQ, qInv);
    }

    throw Error("invalid_response", "Unsupported BCrypt RSA blob magic");
}

std::string signRSASHA256PKCS1DER(const std::string& pkcs1DER, std::string_view message) {
    const auto attrs = cfDictionary({
        {kSecAttrKeyType, kSecAttrKeyTypeRSA},
        {kSecAttrKeyClass, kSecAttrKeyClassPrivate},
    });
    CFRef<CFErrorRef> error;
    const auto keyData = cfData(pkcs1DER);
    CFRef<SecKeyRef> key(SecKeyCreateWithData(keyData.get(), attrs.get(), error.put()));
    if (!key) {
        throw Error("internal_error", "Failed to load device signing key");
    }
    const auto messageData = cfData(message);
    CFRef<CFDataRef> signature(SecKeyCreateSignature(
        key.get(), kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
        messageData.get(), error.put()));
    if (!signature) {
        throw Error("internal_error", "Failed to sign request");
    }
    return bytes(signature.get());
}

}  // namespace ready::xbox
