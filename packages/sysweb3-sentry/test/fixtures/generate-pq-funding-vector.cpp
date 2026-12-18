// Build against Syscoin Core in the SHRINCS-only profile to reproduce the PQ funding vote test vector.
#include <crypto/shrincs_dev.h>
#include <evo/pq_voting_key.h>
#include <governance/governancevote.h>
#include <llmq/pq_global_auth.h>
#include <util/strencodings.h>
#include <iostream>
#include <util/translation.h>

const std::function<std::string(const char*)> G_TRANSLATION_FUN{};

extern "C" size_t syscoin_shrincs_wallet_sign(const unsigned char*, const unsigned char*, uint8_t, unsigned char*, unsigned char*);

int main()
{
    using namespace llmq::pq;
    const auto genesis{uint256S("0000066e1a6b9cfeac8295dce0cc8d9170690a74bc4878cf8a0b412554f5c222")};
    const auto member{uint256S(std::string(64, '3'))};
    const COutPoint collateral{uint256S(std::string(64, '4')), 1};
    std::array<uint8_t,48> seed;
    seed.fill(0x53);
    GovernanceAuthorization auth;
    if (syscoin_shrincs_wallet_sign(seed.data(), nullptr, 0, auth.voting_public_key.data(), nullptr) != 1) return 1;
    auth.signer_type = GovernanceSigner::FUNDING_VOTER;
    auth.pro_tx_hash = member;
    auth.signed_height = 1805;
    auth.signed_block_hash = uint256S("1234567812345678123456781234567812345678123456781234567812345678");
    auth.global_key_version = 4;
    auth.voting_leaf_version = p2mr::SHRINCS_PAYMENT_LEAF;
    VotingKeyRecord record;
    record.key_version = 4;
    record.activated_height = 1700;
    record.commitment = VotingAuthorityCommitment(genesis, auth.voting_public_key);
    CGovernanceVote vote{collateral, uint256S(std::string(64, '2')), VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    vote.SetTime(1700000000);
    const auto digest{GetGovernanceFundingAuthorizationHash(genesis, record, auth, vote.GetSignatureHash())};
    if (!digest || syscoin_shrincs_wallet_sign(seed.data(), digest->begin(), 5,
            auth.voting_public_key.data(), auth.signature.data()) != auth.signature.size()) return 2;
    std::vector<unsigned char> bytes;
    if (!EncodeGovernanceAuthorization(auth, bytes) || !VerifyGovernanceFundingAuthorization(genesis, record, auth, vote.GetSignatureHash())) return 3;
    std::cout << digest->GetHex() << '\n' << vote.GetHash().GetHex() << '\n' << EncodeBase64(bytes) << '\n';
}
