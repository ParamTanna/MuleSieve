"""The OPRF must match the standard byte for byte, or banks and key holders
built by different vendors would compute different tokens.
Vectors: RFC 9497, Appendix A.1 (ristretto255-SHA512)."""
from mulesieve import dkg
from mulesieve.oprf import (CTX_OPRF, CTX_VOPRF, GENERATOR, blind, blind_evaluate_batch,
                            combine_and_finalize, combine_public_shares, evaluate_direct, finalize,
                            generate_proof, s_add, s_inv, s_random, smul, smul_base, verify_proof)

H = bytes.fromhex


def test_rfc9497_oprf_mode():
    sk = H("5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e")
    r = H("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706")
    for x, B_hex, Z_hex, out_hex in [
        (b"\x00",
         "609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c",
         "7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e",
         "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6"),
        (H("5a" * 17),
         "da27ef466870f5f15296299850aa088629945a17d1f5b7f5ff043f76b3c06418",
         "b4cbf5a4f1eeda5a63ce7b77c7d23f461db3fcab0dd28e4e17cecb5c90d02c25",
         "f4a74c9c592497375e796aa837e907b1a045d34306a749db9f34221f7e750cb4f2a6413a6bf6fa5e19ba6348eb673934a722a7ede2e7621306d18951e7cf2c73"),
    ]:
        _, B = blind(x, r, CTX_OPRF)
        assert B.hex() == B_hex
        Z = smul(sk, B)
        assert Z.hex() == Z_hex
        assert finalize(x, smul(s_inv(r), Z)).hex() == out_hex


VOPRF_SK = H("e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909")
VOPRF_PK = H("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e")


def test_rfc9497_voprf_public_key():
    assert smul_base(VOPRF_SK) == VOPRF_PK


def test_rfc9497_voprf_batch_size_1():
    r = H("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706")
    proof_r = H("222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e")
    for x, B_hex, Z_hex, proof_hex, out_hex in [
        (b"\x00",
         "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
         "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
         "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
         "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"),
        (H("5a" * 17),
         "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
         "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
         "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
         "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"),
    ]:
        _, B = blind(x, r, CTX_VOPRF)
        assert B.hex() == B_hex
        Z = smul(VOPRF_SK, B)
        assert Z.hex() == Z_hex
        proof = generate_proof(VOPRF_SK, GENERATOR, VOPRF_PK, [B], [Z], proof_r)
        assert proof.hex() == proof_hex
        assert verify_proof(GENERATOR, VOPRF_PK, [B], [Z], proof)
        assert finalize(x, smul(s_inv(r), Z)).hex() == out_hex


def test_rfc9497_voprf_batch_size_2():
    xs = [b"\x00", H("5a" * 17)]
    rs = [H("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"),
          H("222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e")]
    Bs = [blind(x, r)[1] for x, r in zip(xs, rs)]
    Zs = [smul(VOPRF_SK, B) for B in Bs]
    assert [z.hex() for z in Zs] == [
        "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
        "cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a"]
    proof = generate_proof(VOPRF_SK, GENERATOR, VOPRF_PK, Bs, Zs,
                           H("419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c"))
    assert proof.hex() == ("cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a"
                           "5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08")
    assert verify_proof(GENERATOR, VOPRF_PK, Bs, Zs, proof)


def test_proof_rejects_a_wrong_answer():
    """A holder that returns a wrong value (bug or attack) is caught."""
    k = s_random()
    Y = smul_base(k)
    _, B = blind(b"vpa:someone@okdemo")
    Zs, proof = blind_evaluate_batch(k, Y, [B])
    assert verify_proof(GENERATOR, Y, [B], Zs, proof)
    wrong = smul(s_random(), B)
    assert not verify_proof(GENERATOR, Y, [B], [wrong], proof)
    other_key = s_random()
    Zs2, proof2 = blind_evaluate_batch(other_key, smul_base(other_key), [B])
    assert not verify_proof(GENERATOR, Y, [B], Zs2, proof2)


def _ceremony(epoch=1):
    dealings = {i: dkg.deal(i) for i in dkg.HOLDERS}
    commitments = {i: d.commitments for i, d in dealings.items()}
    states = {j: dkg.finish(j, epoch, {i: dealings[i].shares[j] for i in dkg.HOLDERS}, commitments)
              for j in dkg.HOLDERS}
    return dealings, commitments, states


def test_dkg_any_two_holders_give_the_same_token_as_the_whole_key():
    dealings, commitments, states = _ceremony()
    # The whole key never exists in MuleSieve. Only this test rebuilds it, from two
    # shares, to check that every pair of holders gives the same token as the key.
    from mulesieve.oprf import lagrange_at_zero, s_mul
    k = s_add(s_mul(lagrange_at_zero(1, (1, 2)), states[1].share),
              s_mul(lagrange_at_zero(2, (1, 2)), states[2].share))
    assert smul_base(k) == states[1].group_public_key
    x = b"vpa:shop.owner@okdemo"
    direct = evaluate_direct(k, x)
    for S in [(1, 2), (1, 3), (2, 3)]:
        r, B = blind(x)
        partials = {}
        for i in S:
            Zs, proof = blind_evaluate_batch(states[i].share, states[i].public_share, [B])
            assert verify_proof(GENERATOR, states[i].public_share, [B], Zs, proof)
            partials[i] = Zs[0]
        assert combine_and_finalize(x, r, partials) == direct
    # one holder alone gets nowhere
    r, B = blind(x)
    Z1 = smul(states[1].share, B)
    assert finalize(x, smul(s_inv(r), Z1)) != direct


def test_dkg_public_shares_are_checkable_from_commitments():
    _, commitments, states = _ceremony()
    for j, st in states.items():
        assert dkg.expected_public_share(j, commitments) == st.public_share
    assert combine_public_shares({1: states[1].public_share, 3: states[3].public_share}) \
        == states[2].group_public_key


def test_dkg_rejects_a_bad_share():
    dealings, commitments, _ = _ceremony()
    received = {i: dealings[i].shares[2] for i in dkg.HOLDERS}
    received[3] = s_random().hex()                      # dealer 3 cheats holder 2
    try:
        dkg.finish(2, 1, received, commitments)
        assert False, "should have rejected"
    except ValueError as e:
        assert "dealer 3" in str(e)


def test_new_epoch_changes_every_token():
    _, _, s1 = _ceremony(1)
    _, _, s2 = _ceremony(2)
    x = b"mob:9876543210"
    toks = []
    for states in (s1, s2):
        r, B = blind(x)
        toks.append(combine_and_finalize(x, r, {i: smul(states[i].share, B) for i in (1, 2)}))
    assert toks[0] != toks[1]
