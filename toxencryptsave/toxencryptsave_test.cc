#include "toxencryptsave.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>

namespace {

TEST(ToxEncryptSave, NullArgumentsGetTheirDocumentedErrors)
{
    const std::array<std::uint8_t, 4> passphrase = {'p', 'a', 's', 's'};
    const std::array<std::uint8_t, 4> plaintext = {'d', 'a', 't', 'a'};
    std::array<std::uint8_t, plaintext.size() + TOX_PASS_ENCRYPTION_EXTRA_LENGTH> ciphertext{};
    Tox_Pass_Salt salt{};

    Tox_Err_Key_Derivation derive_err;
    EXPECT_EQ(
        tox_pass_key_derive_with_salt(passphrase.data(), passphrase.size(), nullptr, &derive_err),
        nullptr);
    EXPECT_EQ(derive_err, TOX_ERR_KEY_DERIVATION_NULL);

    Tox_Err_Encryption encrypt_err;
    EXPECT_FALSE(tox_pass_key_encrypt(
        nullptr, plaintext.data(), plaintext.size(), ciphertext.data(), &encrypt_err));
    EXPECT_EQ(encrypt_err, TOX_ERR_ENCRYPTION_NULL);

    std::array<std::uint8_t, plaintext.size()> decrypted{};
    Tox_Err_Decryption decrypt_err;
    EXPECT_FALSE(tox_pass_key_decrypt(
        nullptr, ciphertext.data(), ciphertext.size(), decrypted.data(), &decrypt_err));
    EXPECT_EQ(decrypt_err, TOX_ERR_DECRYPTION_NULL);

    Tox_Err_Get_Salt salt_err;
    EXPECT_FALSE(tox_get_salt(nullptr, salt, &salt_err));
    EXPECT_EQ(salt_err, TOX_ERR_GET_SALT_NULL);
    EXPECT_FALSE(tox_get_salt(ciphertext.data(), nullptr, &salt_err));
    EXPECT_EQ(salt_err, TOX_ERR_GET_SALT_NULL);
}

TEST(ToxEncryptSave, NullPassphraseOfLengthZeroIsTheEmptyPassphrase)
{
    const std::array<std::uint8_t, 4> plaintext = {'d', 'a', 't', 'a'};
    std::array<std::uint8_t, plaintext.size() + TOX_PASS_ENCRYPTION_EXTRA_LENGTH> ciphertext{};
    ASSERT_TRUE(tox_pass_encrypt(
        plaintext.data(), plaintext.size(), nullptr, 0, ciphertext.data(), nullptr));

    std::array<std::uint8_t, plaintext.size()> decrypted{};
    Tox_Err_Decryption err;
    EXPECT_TRUE(
        tox_pass_decrypt(ciphertext.data(), ciphertext.size(), nullptr, 0, decrypted.data(), &err));
    EXPECT_EQ(err, TOX_ERR_DECRYPTION_OK);
    EXPECT_EQ(decrypted, plaintext);

    EXPECT_FALSE(
        tox_pass_decrypt(ciphertext.data(), ciphertext.size(), nullptr, 4, decrypted.data(), &err));
    EXPECT_EQ(err, TOX_ERR_DECRYPTION_NULL);
}

}  // namespace
