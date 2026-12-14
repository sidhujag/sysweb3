// Public synthetic keys only. Built against pinned Syscoin Core libraries.
// For SHA-256 vectors use generate-shrincs-vectors.cpp.
#include <crypto/sha256.h>
#include <hash.h>
#include <streams.h>
#include <bech32.h>
#include <util/strencodings.h>
#include <llmq/pq_global_auth.h>
#include <evo/pq_providertx.h>
#include <evo/pq_voting_key.h>
#include <evo/providertx.h>
#include <wallet/pqkey.h>
#include <util/translation.h>
const std::function<std::string(const char*)> G_TRANSLATION_FUN{};
#include <dashbls/bls.hpp>
#include <secp256k1.h>
#include <secp256k1_recovery.h>
#include <array>
#include <cstdio>
#include <string>
#include <vector>

template<class R> std::string hex(const R& r) { static const char* h="0123456789abcdef"; std::string s; for(auto c:r){s+=h[(uint8_t)c>>4];s+=h[(uint8_t)c&15];}return s; }
template<class R> uint256 hash256(const R& r) { uint256 out; CHash256().Write(Span<const unsigned char>{reinterpret_cast<const unsigned char*>(r.data()),r.size()}).Finalize(out); return out; }
template<class R> void raw(CDataStream& s,const R& r) {s.write(AsBytes(Span{r}));}
uint256 uniform(unsigned char v) { uint256 h;std::fill(h.begin(),h.end(),v);return h; }
std::string address(const std::array<uint8_t,20>& key) { std::vector<uint8_t> d{0};ConvertBits<8,5,true>([&](uint8_t v){d.push_back(v);},key.begin(),key.end());return bech32::Encode(bech32::Encoding::BECH32,"tsys",d); }
std::vector<uint8_t> secpsign(const uint256& h) {
    auto* ctx=secp256k1_context_create(SECP256K1_CONTEXT_SIGN);std::array<uint8_t,32> sk{};sk.back()=3;
    secp256k1_ecdsa_recoverable_signature sig; if(!secp256k1_ecdsa_sign_recoverable(ctx,&sig,h.begin(),sk.data(),secp256k1_nonce_function_rfc6979,nullptr))std::abort();
    std::vector<uint8_t> out(65);int rec;secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx,out.data()+1,&rec,&sig);out[0]=31+rec;secp256k1_context_destroy(ctx);return out;
}
int main() {
    const auto genesis=uniform(0x44),protx=uniform(0x11),collateral=uniform(0x33);
    std::vector<uint8_t> fundingScript{0,20};fundingScript.insert(fundingScript.end(),20,0x34);
    CDataStream funding(SER_NETWORK,0);funding<<uint32_t{2}<<uint8_t{1}<<uniform(0)<<uint32_t{0xffffffff}<<std::vector<uint8_t>{1,1}<<uint32_t{0xffffffff}<<uint8_t{1}<<uint64_t{1000000}<<fundingScript<<uint32_t{0};
    const auto prevtx=hash256(funding);
    CDataStream inputs(SER_NETWORK,0);inputs<<prevtx<<uint32_t{0};const auto inputhash=hash256(inputs);
    std::array<uint8_t,20> owner{},voting{},payoutkey{};owner.fill(0x66);voting.fill(0x77);payoutkey.fill(0x88);
    std::vector<uint8_t> payout{0,20};payout.insert(payout.end(),payoutkey.begin(),payoutkey.end());
    std::array<uint8_t,16> service{};service[10]=service[11]=0xff;service[12]=127;service[15]=1;
    const std::array<uint8_t,2> port{0x47,0xbf};std::vector<uint8_t> blssk(32);blssk.back()=1;
    const auto bls=bls::PrivateKey::FromByteVector(blssk);const auto blspub=bls.GetG1Element().Serialize(false);
    CDataStream registration(SER_GETHASH,0);registration<<uint16_t{2}<<uint16_t{0}<<uint16_t{0}<<collateral<<uint32_t{2};
    raw(registration,service);raw(registration,port);
    raw(registration,owner);raw(registration,blspub);raw(registration,voting);
    registration<<uint16_t{250}<<payout<<inputhash;const auto reghash=hash256(registration);
    auto reversed_hash=std::vector<uint8_t>(reghash.begin(),reghash.end());std::reverse(reversed_hash.begin(),reversed_hash.end());
    const std::string message=address(payoutkey)+"|250|"+address(owner)+"|"+address(voting)+"|"+hex(reversed_hash);
    CDataStream ms(SER_GETHASH,0);ms<<std::string{"Syscoin Signed Message:\n"}<<message;const auto messagehash=hash256(ms);
    CDataStream registrar(SER_GETHASH,0);registrar<<uint16_t{2}<<protx<<uint16_t{0};raw(registrar,blspub);raw(registrar,voting);registrar<<payout<<inputhash;
    const auto registrarhash=hash256(registrar);
    CDataStream revoke(SER_GETHASH,0);revoke<<uint16_t{2}<<protx<<uint16_t{2}<<inputhash;const auto revokehash=hash256(revoke);
    const auto revokesig=bls::BasicSchemeMPL().Sign(bls,std::vector<uint8_t>(revokehash.begin(),revokehash.end())).Serialize(false);
    std::printf("{\"fundingTransaction\":\"%s\",\"legacyRegistration\":{\"preimage\":\"%s\",\"payloadHash\":\"%s\",\"message\":\"%s\",\"digest\":\"%s\",\"signature\":\"%s\"},\"legacyRegistrar\":{\"preimage\":\"%s\",\"digest\":\"%s\",\"signature\":\"%s\"},\"legacyRevoke\":{\"preimage\":\"%s\",\"digest\":\"%s\",\"signature\":\"%s\"}}\n",hex(funding).c_str(),hex(registration).c_str(),hex(reghash).c_str(),message.c_str(),hex(messagehash).c_str(),hex(secpsign(messagehash)).c_str(),hex(registrar).c_str(),hex(registrarhash).c_str(),hex(secpsign(registrarhash)).c_str(),hex(revoke).c_str(),hex(revokehash).c_str(),hex(revokesig).c_str());
}
