import { z } from "zod";

import { AVATAR_FALLBACK, CAL_URL } from "@calcom/lib/constants";
import type { User } from "@calcom/prisma/client";

/**
 * Gives an organization aware avatar url for a user
 * It ensures that the wrong avatar isn't fetched by ensuring that organizationId is always passed
 * It should always return a fully formed url
 */

// Sometimes AVATAR_FALLBACK is used directly, other times through getUserAvatarUrl. Let's not add basepath twice
export const getUserAvatarUrl = (user: Pick<User, "avatarUrl"> | undefined) => {
  if (user?.avatarUrl) {
    const isAbsoluteUrl = z.string().url().safeParse(user.avatarUrl).success;
    const isDataUrl = user.avatarUrl.startsWith("data:");

    if (isAbsoluteUrl || isDataUrl) {
      return user.avatarUrl;
    } else {
      // For relative URLs, just add to CAL_URL without extra basepath
      // CAL_URL already includes the basepath
      if (user.avatarUrl.startsWith("/api/avatar")) {
        return `${CAL_URL}/api/avatar/${user.avatarUrl.split("/").pop()}`;
      }
      return CAL_URL + user.avatarUrl;
    }
  }
  return CAL_URL + AVATAR_FALLBACK;
};
