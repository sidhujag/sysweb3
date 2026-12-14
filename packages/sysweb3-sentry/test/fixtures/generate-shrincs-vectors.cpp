// Public synthetic keys only. Built against pinned Syscoin Core libraries.
#include <crypto/shrincs_dev.h>
#include <hash.h>
#include <streams.h>
#include <llmq/pq_global_auth.h>
#include <evo/pq_providertx.h>
#include <evo/pq_voting_key.h>
#include <evo/providertx.h>
#include <wallet/pqkey.h>
#include <util/translation.h>
#include <masternode/pq_operatorkeys.h>
#include <univalue.h>
#include <secp256k1.h>
#include <secp256k1_recovery.h>
#include <array>
#include <cstdio>
#include <string>
#include <vector>

const std::function<std::string(const char*)> G_TRANSLATION_FUN{};

template <class R> std::string hex(const R& r)
{
    static const char* h = "0123456789abcdef";
    std::string s;
    for (auto c : r) {
        s += h[(uint8_t)c >> 4];
        s += h[(uint8_t)c & 15];
    }
    return s;
}
template <class R> uint256 hash256(const R& r)
{
    uint256 out;
    CHash256()
        .Write(Span<const unsigned char>{reinterpret_cast<const unsigned char*>(r.data()), r.size()})
        .Finalize(out);
    return out;
}
template <class R> void raw(CDataStream& s, const R& r) { s.write(AsBytes(Span{r})); }
uint256 uniform(unsigned char v)
{
    uint256 h;
    std::fill(h.begin(), h.end(), v);
    return h;
}
std::vector<uint8_t> secpsign(const uint256& h)
{
    auto* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
    std::array<uint8_t, 32> sk{};
    sk.back() = 3;
    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_sign_recoverable(ctx, &sig, h.begin(), sk.data(), secp256k1_nonce_function_rfc6979, nullptr))
        std::abort();
    std::vector<uint8_t> out(65);
    int rec;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, out.data() + 1, &rec, &sig);
    out[0] = 31 + rec;
    secp256k1_context_destroy(ctx);
    return out;
}
int main()
{
    const auto genesis = uint256S("0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222"),
               protx = uniform(0x11), collateral = uniform(0x33);
    std::vector<uint8_t> fundingScript{0, 20};
    fundingScript.insert(fundingScript.end(), 20, 0x34);
    CDataStream funding(SER_NETWORK, 0);
    funding << uint32_t{2} << uint8_t{1} << uniform(0) << uint32_t{0xffffffff} << std::vector<uint8_t>{1, 1}
            << uint32_t{0xffffffff} << uint8_t{1} << uint64_t{1000000} << fundingScript << uint32_t{0};
    const auto prevtx = hash256(funding);
    CDataStream inputs(SER_NETWORK, 0);
    inputs << prevtx << uint32_t{0};
    const auto inputhash = hash256(inputs);
    std::array<uint8_t, 20> owner{}, voting{}, payoutkey{};
    owner.fill(0x66);
    voting.fill(0x77);
    payoutkey.fill(0x88);
    std::vector<uint8_t> payout{0, 20};
    payout.insert(payout.end(), payoutkey.begin(), payoutkey.end());
    std::array<uint8_t, 16> service{};
    service[10] = service[11] = 0xff;
    service[12] = 127;
    service[15] = 1;
    const std::array<uint8_t, 2> port{0x47, 0xbf};
    using namespace llmq::pq;
    std::array<uint8_t, 48> seed{};
    for (size_t i = 0; i < seed.size(); ++i)
        seed[i] = i;
    auto key = OperatorCredential::FromSeed(genesis, seed);
    if (!key)
        return 1;
    llmq::pq::GlobalKeyRecord record;
    record.key_version = 1;
    record.activated_height = 1440;
    record.child_key_commitment.generation = 1;
    record.child_key_commitment.first_epoch = 7;
    record.child_key_commitment.tree_id = uniform(0x66);
    record.child_key_commitment.root = uniform(0x77);
    if (!key->GetPublicKey(record.public_key))
        return 2;
    auto sign = [](const OperatorCredential& signer, GlobalAuthPurpose purpose, const uint256& digest) {
        GlobalSignature out{};
        if (!signer.Sign(purpose, digest, out))
            std::abort();
        return out;
    };
    UniValue out(UniValue::VOBJ), pq(UniValue::VOBJ);
    CDataStream serialized(SER_NETWORK, 0), child(SER_NETWORK, 0);
    serialized << record;
    child << record.child_key_commitment;
    ProviderServiceAuthorization service_auth;
    service_auth.payload_version = 4;
    service_auth.pro_tx_hash = protx;
    service_auth.global_key_version = 1;
    service_auth.service.network = EndpointNetwork::IPV4;
    service_auth.service.address_size = 4;
    service_auth.service.address[0] = 127;
    service_auth.service.address[3] = 1;
    service_auth.service.port = 18367;
    service_auth.operator_payout_script = std::vector<uint8_t>{0, 20};
    service_auth.operator_payout_script.insert(service_auth.operator_payout_script.end(), 20, 0x33);
    service_auth.nevm_address.emplace();
    service_auth.nevm_address->fill(0x55);
    CDataStream prevouts(SER_NETWORK, 0);
    prevouts << uniform(0x22) << uint32_t{1};
    service_auth.transaction_inputs_hash = hash256(prevouts);
    const auto service_hash = GetProviderServiceAuthorizationHash(genesis, record, service_auth).value();
    const auto service_sig = sign(*key, GlobalAuthPurpose::PROVIDER_SERVICE, service_hash);
    if (!VerifyProviderServiceAuthorization(genesis, record, service_auth, service_sig))
        return 2;
    pq.pushKV("genesisHash", genesis.GetHex());
    pq.pushKV("seed", hex(seed));
    pq.pushKV("publicKey", hex(record.public_key));
    pq.pushKV("globalRecordHex", hex(serialized));
    pq.pushKV("childKeyCommitmentHex", hex(child));
    pq.pushKV("authorizationHash", hex(service_hash));
    pq.pushKV("signatureHash", hex(hash256(service_sig)));
    out.pushKV("pq", pq);
    llmq::pq::ProviderRevokeAuthorization auth;
    auth.payload_version = 3;
    auth.pro_tx_hash = protx;
    auth.global_key_version = 1;
    auth.reason = 2;
    auth.transaction_inputs_hash = inputhash;
    auto revoke_pq_hash = llmq::pq::GetProviderRevokeAuthorizationHash(genesis, record, auth);
    if (!revoke_pq_hash)
        return 3;
    const auto signature = sign(*key, GlobalAuthPurpose::PROVIDER_REVOKE, *revoke_pq_hash);
    if (!VerifyProviderRevokeAuthorization(genesis, record, auth, signature))
        return 3;
    UniValue revoke(UniValue::VOBJ);
    revoke.pushKV("digest", hex(*revoke_pq_hash));
    revoke.pushKV("signatureHash", hex(hash256(signature)));
    out.pushKV("pqRevoke", revoke);
    auto candidate = record;
    candidate.activated_height = 0;
    llmq::pq::GlobalKeyTxPayload op;
    op.pro_tx_hash = protx;
    op.candidate = candidate;
    op.transaction_inputs_hash = inputhash;
    auto ownerhash = llmq::pq::GetGlobalOwnerRegistrationAuthorizationHash(genesis, op);
    if (!ownerhash)
        return 5;
    auto pophash = llmq::pq::GetGlobalRegistrationAuthorizationHash(genesis, protx, candidate, inputhash);
    if (!pophash)
        return 6;
    const auto popsig = sign(*key, GlobalAuthPurpose::GLOBAL_REGISTRATION, *pophash);
    UniValue initial(UniValue::VOBJ);
    initial.pushKV("ownerDigest", hex(*ownerhash));
    initial.pushKV("ownerSignature", hex(secpsign(*ownerhash)));
    initial.pushKV("operatorDigest", hex(*pophash));
    initial.pushKV("operatorSignatureHash", hex(hash256(popsig)));
    out.pushKV("globalInitial", initial);
    wallet::CKeyingMaterial master(64);
    for (size_t i = 0; i < 32; ++i)
        master[i] = static_cast<uint8_t>(i);
    std::copy(genesis.begin(), genesis.end(), master.begin() + 32);
    uint256 nonce;
    for (size_t i = 0; i < 32; ++i)
        nonce.begin()[i] = static_cast<uint8_t>(31 - i);
    shrincs_dev::PublicKey opening{}, successor_key{};
    if (!wallet::DeriveShrincsOwner(master, nullptr, 0, {}, opening) ||
        !wallet::DeriveShrincsOwner(master, &protx, 2, nonce, successor_key))
        return 4;
    const auto owner_root = llmq::pq::OwnerAuthorityCommitment(genesis, opening);
    const auto next_root = llmq::pq::OwnerAuthorityCommitment(genesis, successor_key);
    shrincs_dev::PublicKey voting_key{};
    voting_key.fill(0x99);
    const auto voting_root = llmq::pq::VotingAuthorityCommitment(genesis, voting_key);
    auto owner_sign = [&](const uint256& digest) {
        std::vector<uint8_t> sig;
        shrincs_dev::PublicKey check;
        if (!wallet::DeriveShrincsOwner(master, nullptr, 0, {}, check, wallet::ShrincsOwnerOperation::DETACHED, digest,
                                        &sig) ||
            check != opening)
            std::abort();
        return hex(hash256(sig));
    };
    CDataStream reg(SER_GETHASH, 0);
    reg << uint16_t{3} << uint16_t{0} << uint16_t{0} << collateral << uint32_t{2};
    raw(reg, service);
    raw(reg, port);
    raw(reg, owner);
    raw(reg, voting);
    reg << uint16_t{250} << payout << inputhash << voting_root << owner_root;
    CProUpRegTx update;
    update.nVersion = update.PQ_VERSION;
    update.nMode = update.SHRINCS_SUCCESSOR;
    update.proTxHash = protx;
    std::copy(voting.begin(), voting.end(), update.keyIDVoting.begin());
    update.scriptPayout = CScript{payout.begin(), payout.end()};
    update.inputsHash = inputhash;
    update.pqVotingCommitment = voting_root;
    update.pqOwnerLeafVersion = shrincs_dev::OWNER_SUITE;
    update.shrincsOwnerOpening = opening;
    update.pqOwnerCommitment = next_root;
    update.ownerKeyVersion = 1;
    update.pqOwnerDerivationNonce = nonce;
    CDataStream update_bytes(SER_GETHASH, 0);
    update_bytes << update;
    const auto update_hash = GetProUpRegOwnerAuthorizationHash(genesis, update);
    op.owner_type = llmq::pq::GlobalKeyOwner::P2MR;
    op.owner_key_version = 1;
    op.owner_leaf_version = shrincs_dev::OWNER_SUITE;
    op.shrincs_owner_opening = opening;
    op.next_owner_commitment = next_root;
    op.next_owner_nonce = nonce;
    const auto initial_hash = llmq::pq::GetGlobalOwnerRegistrationAuthorizationHash(genesis, op);
    auto next = record;
    next.key_version = 2;
    next.activated_height = 0;
    std::array<uint8_t, 48> next_seed{};
    next_seed.fill(1);
    auto next_key = OperatorCredential::FromSeed(genesis, next_seed);
    if (!next_key || !next_key->GetPublicKey(next.public_key))
        return 9;
    op.operation = llmq::pq::GlobalKeyOperation::ROTATE;
    op.candidate = next;
    const auto owner_rotation = llmq::pq::GetGlobalOwnerRegistrationAuthorizationHash(genesis, op);
    const auto operator_rotation =
        llmq::pq::GetGlobalRotationAuthorizationHash(genesis, protx, record, next, inputhash);
    if (!initial_hash || !owner_rotation || !operator_rotation)
        return 10;
    UniValue registration(UniValue::VOBJ), registrar(UniValue::VOBJ), enrolled(UniValue::VOBJ),
        rotation(UniValue::VOBJ);
    registration.pushKV("preimage", hex(reg));
    registration.pushKV("master", hex(master));
    registration.pushKV("opening", hex(opening));
    registration.pushKV("ownerRoot", hex(owner_root));
    registration.pushKV("votingRoot", hex(voting_root));
    out.pushKV("pqOwnerRegistration", registration);
    registrar.pushKV("preimage", hex(update_bytes));
    registrar.pushKV("digest", hex(update_hash));
    registrar.pushKV("nonce", nonce.GetHex());
    registrar.pushKV("successorKey", hex(successor_key));
    registrar.pushKV("successorRoot", hex(next_root));
    registrar.pushKV("updateSignatureHash", owner_sign(update_hash));
    out.pushKV("pqRegistrar", registrar);
    enrolled.pushKV("digest", hex(initial_hash.value()));
    enrolled.pushKV("signatureHash", owner_sign(initial_hash.value()));
    out.pushKV("globalPQOwner", enrolled);
    const auto old_auth = sign(*key, GlobalAuthPurpose::GLOBAL_ROTATION, operator_rotation.value());
    const auto new_auth = sign(*next_key, GlobalAuthPurpose::ROTATION_POSSESSION, operator_rotation.value());
    if (!VerifyGlobalKeyRotation(genesis, protx, record, next, inputhash, old_auth, new_auth))
        return 5;
    rotation.pushKV("candidatePublicKey", hex(next.public_key));
    rotation.pushKV("digest", hex(operator_rotation.value()));
    rotation.pushKV("signatureHash", hex(hash256(old_auth)));
    rotation.pushKV("candidateProofHash", hex(hash256(new_auth)));
    rotation.pushKV("ownerDigest", hex(owner_rotation.value()));
    rotation.pushKV("ownerSignatureHash", owner_sign(owner_rotation.value()));
    out.pushKV("globalRotation", rotation);
    std::puts(out.write(2).c_str());
}
