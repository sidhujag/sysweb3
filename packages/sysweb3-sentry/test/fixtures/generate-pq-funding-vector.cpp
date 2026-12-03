// Build against Syscoin Core PR #609 to reproduce the PQ funding vote test vector.
#include <crypto/slhdsa/slhdsa.h>
#include <evo/pq_voting_key.h>
#include <governance/governancevote.h>
#include <llmq/pq_global_auth.h>
#include <util/strencodings.h>
#include <iostream>
#include <util/translation.h>

const std::function<std::string(const char*)> G_TRANSLATION_FUN{};

int main()
{
    using namespace llmq::pq;
    const auto genesis{uint256S(std::string(64, '1'))};
    const auto member{uint256S(std::string(64, '3'))};
    const COutPoint collateral{uint256S(std::string(64, '4')), 1};
    slhdsa::KeyGenerationSeed seed;
    seed.fill(0x53);
    auto signer{slhdsa::GenerateSecretKey(seed)};
    GovernanceAuthorization auth;
    if (!signer || !signer->GetPublicKey(auth.voting_public_key)) return 1;
    auth.signer_type = GovernanceSigner::FUNDING_VOTER;
    auth.pro_tx_hash = member;
    auth.signed_height = 1805;
    auth.signed_block_hash = uint256S("1234567812345678123456781234567812345678123456781234567812345678");
    auth.global_key_version = 4;
    auth.voting_leaf_version = p2mr::SLH_LEAF_VERSION;
    VotingKeyRecord record;
    record.key_version = 4;
    record.activated_height = 1700;
    record.commitment = VotingAuthorityCommitment(genesis, auth.voting_public_key);
    CGovernanceVote vote{collateral, uint256S(std::string(64, '2')), VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
    vote.SetTime(1700000000);
    const auto digest{GetGovernanceFundingAuthorizationHash(genesis, record, auth, vote.GetSignatureHash())};
    if (!digest || !slhdsa::SignDeterministic(*signer, std::span{digest->begin(), digest->size()},
            GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_PROPOSAL_FUNDING_VOTE), auth.signature)) return 2;
    std::vector<unsigned char> bytes;
    if (!EncodeGovernanceAuthorization(auth, bytes) || !VerifyGovernanceFundingAuthorization(genesis, record, auth, vote.GetSignatureHash())) return 3;
    std::cout << digest->GetHex() << '\n' << vote.GetHash().GetHex() << '\n' << EncodeBase64(bytes) << '\n';
}
