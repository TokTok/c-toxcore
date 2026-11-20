#include "toxav.h"

#include <gtest/gtest.h>

#include <cstdint>

#include "../toxcore/tox.h"

namespace {

TEST(ToxAV, OneSessionPerTox)
{
    Tox *tox = tox_new(nullptr, nullptr);
    ASSERT_NE(tox, nullptr);

    ToxAV *av = toxav_new(tox, nullptr);
    ASSERT_NE(av, nullptr);

    Toxav_Err_New err;
    EXPECT_EQ(toxav_new(tox, &err), nullptr);
    EXPECT_EQ(err, TOXAV_ERR_NEW_MULTIPLE);

    // Once the first one is gone, a new one can take its place.
    toxav_kill(av);
    av = toxav_new(tox, &err);
    EXPECT_NE(av, nullptr);
    EXPECT_EQ(err, TOXAV_ERR_NEW_OK);

    toxav_kill(av);
    tox_kill(tox);
}

TEST(ToxAV, NullArgumentsGetTheirDocumentedErrors)
{
    Toxav_Err_New new_err;
    EXPECT_EQ(toxav_new(nullptr, &new_err), nullptr);
    EXPECT_EQ(new_err, TOXAV_ERR_NEW_NULL);

    Tox *tox = tox_new(nullptr, nullptr);
    ASSERT_NE(tox, nullptr);
    ToxAV *av = toxav_new(tox, nullptr);
    ASSERT_NE(av, nullptr);

    const std::uint8_t plane[4] = {0};
    Toxav_Err_Send_Frame frame_err;
    EXPECT_FALSE(toxav_audio_send_frame(av, 0, nullptr, 960, 1, 48000, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, nullptr, plane, plane, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, plane, nullptr, plane, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);
    EXPECT_FALSE(toxav_video_send_frame(av, 0, 2, 2, plane, plane, nullptr, &frame_err));
    EXPECT_EQ(frame_err, TOXAV_ERR_SEND_FRAME_NULL);

    toxav_kill(av);
    tox_kill(tox);
}

TEST(ToxAV, KillTakesNull) { toxav_kill(nullptr); }

}  // namespace
