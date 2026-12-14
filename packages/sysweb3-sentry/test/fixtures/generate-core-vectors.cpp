// For SHA-256 vectors use generate-shrincs-vectors.cpp.
#include <crypto/sha256.h>
#include <hash.h>
#include <streams.h>
#include <llmq/pq_global_auth.h>
#include <dashbls/bls.hpp>
#include <array>
#include <cstdio>
#include <vector>
#include <string>

template<class R> std::string hex(const R& r) { static const char* h="0123456789abcdef"; std::string s; for(auto c:r){s+=h[(uint8_t)c>>4];s+=h[(uint8_t)c&15];}return s; }
template<class R> uint256 hash256(const R& r) { uint256 out; CHash256().Write(Span<const unsigned char>{reinterpret_cast<const unsigned char*>(r.data()),r.size()}).Finalize(out); return out; }
int main() {
    const auto uniform=[](unsigned char c){uint256 h;std::fill(h.begin(),h.end(),c);return h;};
    const auto genesis=uniform(0x44), protx=uniform(0x11), prevtx=uniform(0x22);
    CDataStream prevouts(SER_NETWORK,0); prevouts << prevtx << uint32_t{1};
    const auto inputs_hash=hash256(prevouts);
    std::vector<unsigned char> payout{0,20}; payout.insert(payout.end(),20,0x33);
    std::vector<unsigned char> nevm(20,0x55);
    std::array<unsigned char,16> addr{};addr[10]=0xff;addr[11]=0xff;addr[12]=127;addr[15]=1;
    CDataStream payload(SER_NETWORK,0);payload << uint16_t{3} << protx;
    payload.write(AsBytes(Span{addr})); const std::array<unsigned char,2> port{0x47,0xbf};payload.write(AsBytes(Span{port}));
    payload << payout << inputs_hash << nevm;
    const auto legacy_hash=hash256(payload);
    std::vector<uint8_t> secret(32);secret.back()=1;
    const auto sk=bls::PrivateKey::FromByteVector(secret);
    const std::vector<uint8_t> legacy_digest(legacy_hash.begin(),legacy_hash.end());
    const auto sig=bls::BasicSchemeMPL().Sign(sk,legacy_digest).Serialize(false);
    const auto pub=sk.GetG1Element().Serialize(false);
    std::printf("{\"legacy\":{\"payloadPreimageHex\":\"%s\",\"inputsHash\":\"%s\",\"authorizationHash\":\"%s\",\"publicKey\":\"%s\",\"signature\":\"%s\"}}\n",hex(payload).c_str(),hex(inputs_hash).c_str(),hex(legacy_hash).c_str(),hex(pub).c_str(),hex(sig).c_str());
}
