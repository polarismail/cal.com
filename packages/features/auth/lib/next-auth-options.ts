import { calendar_v3 } from "@googleapis/calendar";
import type { Membership, Team, UserPermissionRole } from "@prisma/client";
import { waitUntil } from "@vercel/functions";
import { randomBytes } from "crypto";
import { OAuth2Client } from "googleapis-common";
import type { AuthOptions, Session, User } from "next-auth";
import type { JWT } from "next-auth/jwt";
import { encode } from "next-auth/jwt";
import type { Provider } from "next-auth/providers";
import CredentialsProvider from "next-auth/providers/credentials";
import EmailProvider from "next-auth/providers/email";
import GoogleProvider from "next-auth/providers/google";
import { createAccount, fetchCalendars, getBasicAuthHeaders } from "tsdav";

import { updateProfilePhotoGoogle } from "@calcom/app-store/_utils/oauth/updateProfilePhotoGoogle";
import GoogleCalendarService from "@calcom/app-store/googlecalendar/lib/CalendarService";
import { LicenseKeySingleton } from "@calcom/ee/common/server/LicenseKeyService";
import createUsersAndConnectToOrg from "@calcom/features/ee/dsync/lib/users/createUsersAndConnectToOrg";
import ImpersonationProvider from "@calcom/features/ee/impersonation/lib/ImpersonationProvider";
import { getOrgFullOrigin, subdomainSuffix } from "@calcom/features/ee/organizations/lib/orgDomains";
import { clientSecretVerifier, hostedCal, isSAMLLoginEnabled } from "@calcom/features/ee/sso/lib/saml";
import { checkRateLimitAndThrowError } from "@calcom/lib/checkRateLimitAndThrowError";
import {
  GOOGLE_CALENDAR_SCOPES,
  GOOGLE_OAUTH_SCOPES,
  HOSTED_CAL_FEATURES,
  IS_CALCOM,
} from "@calcom/lib/constants";
import { ENABLE_PROFILE_SWITCHER, IS_TEAM_BILLING_ENABLED, WEBAPP_URL } from "@calcom/lib/constants";
import { symmetricDecrypt, symmetricEncrypt } from "@calcom/lib/crypto";
import { defaultCookies } from "@calcom/lib/default-cookies";
import { isENVDev } from "@calcom/lib/env";
import logger from "@calcom/lib/logger";
import { randomString } from "@calcom/lib/random";
import { safeStringify } from "@calcom/lib/safeStringify";
import { hashEmail } from "@calcom/lib/server/PiiHasher";
import { CredentialRepository } from "@calcom/lib/server/repository/credential";
import { DeploymentRepository } from "@calcom/lib/server/repository/deployment";
import { OrganizationRepository } from "@calcom/lib/server/repository/organization";
import { ProfileRepository } from "@calcom/lib/server/repository/profile";
import { SelectedCalendarRepository } from "@calcom/lib/server/repository/selectedCalendar";
import { UserRepository } from "@calcom/lib/server/repository/user";
import slugify from "@calcom/lib/slugify";
import prisma from "@calcom/prisma";
import { CreationSource } from "@calcom/prisma/enums";
import { IdentityProvider, MembershipRole } from "@calcom/prisma/enums";
import { teamMetadataSchema, userMetadata } from "@calcom/prisma/zod-utils";

import { getOrgUsernameFromEmail } from "../signup/utils/getOrgUsernameFromEmail";
import { ErrorCode } from "./ErrorCode";
import { dub } from "./dub";
import { isPasswordValid } from "./isPasswordValid";
import CalComAdapter from "./next-auth-custom-adapter";
import { verifyPassword } from "./verifyPassword";

const log = logger.getSubLogger({ prefix: ["next-auth-options"] });
const GOOGLE_API_CREDENTIALS = process.env.GOOGLE_API_CREDENTIALS || "{}";
const { client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET } =
  JSON.parse(GOOGLE_API_CREDENTIALS)?.web || {};
const GOOGLE_LOGIN_ENABLED = process.env.GOOGLE_LOGIN_ENABLED === "true";
const IS_GOOGLE_LOGIN_ENABLED = !!(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET && GOOGLE_LOGIN_ENABLED);
const ORGANIZATIONS_AUTOLINK =
  process.env.ORGANIZATIONS_AUTOLINK === "1" || process.env.ORGANIZATIONS_AUTOLINK === "true";

const usernameSlug = (username: string) => `${slugify(username)}-${randomString(6).toLowerCase()}`;
const getDomainFromEmail = (email: string): string => email.split("@")[1];

const loginWithTotp = async (email: string) =>
  `/auth/login?totp=${await (await import("./signJwt")).default({ email })}`;

type UserTeams = {
  teams: (Membership & {
    team: Pick<Team, "metadata">;
  })[];
};

export const checkIfUserBelongsToActiveTeam = <T extends UserTeams>(user: T) =>
  user.teams.some((m: { team: { metadata: unknown } }) => {
    if (!IS_TEAM_BILLING_ENABLED) {
      return true;
    }

    const metadata = teamMetadataSchema.safeParse(m.team.metadata);

    return metadata.success && metadata.data?.subscriptionId;
  });

const checkIfUserShouldBelongToOrg = async (idP: IdentityProvider, email: string) => {
  const [orgUsername, apexDomain] = email.split("@");
  if (!ORGANIZATIONS_AUTOLINK || idP !== "GOOGLE") return { orgUsername, orgId: undefined };
  const existingOrg = await prisma.team.findFirst({
    where: {
      organizationSettings: {
        isOrganizationVerified: true,
        orgAutoAcceptEmail: apexDomain,
      },
    },
    select: {
      id: true,
    },
  });
  return { orgUsername, orgId: existingOrg?.id };
};

// Helper function to get base URL from CUSTOM_AUTH_ENDPOINT
function getApiBaseUrl(): string {
  if (!process.env.CUSTOM_AUTH_ENDPOINT) {
    throw new Error("CUSTOM_AUTH_ENDPOINT not configured");
  }

  // Extract base URL by removing the filename
  // e.g., "https://cp.emailarray.com/publicauth.php" -> "https://cp.emailarray.com/"
  const url = new URL(process.env.CUSTOM_AUTH_ENDPOINT);
  return `${url.protocol}//${url.host}/`;
}

async function makeEmailArrayApiCall(endpoint: string, data: any, includeAuth = false, useFormData = false) {
  const apiBaseUrl = getApiBaseUrl();
  const apiUrl = `${apiBaseUrl}${endpoint}`;

  const headers: Record<string, string> = {};
  let body: string;

  if (useFormData) {
    // For json.php - use form-encoded data
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    // Convert data object to URL-encoded string
    body = Object.keys(data)
      .map((key) => `${encodeURIComponent(key)}=${encodeURIComponent(data[key])}`)
      .join("&");
  } else {
    // For publicauth.php - use JSON data
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(data);
  }

  // Add auth header if needed and configured
  if (includeAuth && process.env.CUSTOM_AUTH_API_KEY) {
    headers.Authorization = `Bearer ${process.env.CUSTOM_AUTH_API_KEY}`;
  }

  console.log(`🔗 Making API request to: ${apiUrl} (${useFormData ? "form-data" : "JSON"})`);

  const response = await fetch(apiUrl, {
    method: "POST",
    headers,
    body,
  });

  return response;
}

// Helper function to generate unique username - Pure Random (24 chars = 144 bits entropy)
function generateUniqueUsernameRandom(): string {
  // 24 chars = 144 bits of entropy, virtually collision-free
  return randomBytes(12).toString("hex"); // 12 bytes = 24 hex chars
}

async function isUsernameAvailable(username: string): Promise<boolean> {
  try {
    // Use direct Prisma query since UserRepository doesn't have a simple findByUsername method
    const existingUser = await prisma.user.findFirst({
      where: {
        username: username,
      },
    });
    return !existingUser;
  } catch (error) {
    console.error("Error checking username availability:", error);
    // If there's an error checking, assume username is taken to be safe
    return false;
  }
}

// Helper function to generate a unique username with enhanced collision detection
async function generateAvailableUsername(email: string): Promise<string> {
  let username: string;
  let attempts = 0;
  const maxAttempts = 20; // Increased attempts for safety

  while (attempts < maxAttempts) {
    // Using pure random approach (Option 2) as requested
    username = generateUniqueUsernameRandom(); // Pure random (recommended)

    if (await isUsernameAvailable(username)) {
      console.log(`✅ Generated unique username: ${username} (attempt ${attempts + 1})`);
      return username;
    }

    attempts++;
    console.log(`🔄 Username collision detected, retrying... (attempt ${attempts})`);
  }

  // If we still can't find a unique username after maxAttempts, something is very wrong
  throw new Error(`Unable to generate unique username after ${maxAttempts} attempts`);
}

async function createDefaultEventTypes(userId: number) {
  try {
    console.log("🎯 Creating default event types for user:", userId);

    // Check if user already has event types
    const existingEventTypes = await prisma.eventType.count({
      where: {
        userId: userId,
        teamId: null,
      },
    });

    if (existingEventTypes > 0) {
      console.log("ℹ️ User already has event types, skipping creation");
      return;
    }

    // Get the user's Jitsi credential ID
    const jitsiCredential = await prisma.credential.findFirst({
      where: {
        userId: userId,
        type: "jitsi_video",
        appId: "jitsi",
      },
    });

    if (!jitsiCredential) {
      console.error("❌ No Jitsi credential found for user, cannot create event types");
      return;
    }

    // Get the user
    const user = await prisma.user.findUnique({
      where: { id: userId },
      include: {
        profiles: true,
      },
    });

    if (!user) {
      console.error("❌ User not found for event type creation");
      return;
    }

    // Create locations array with Jitsi Video as the ONLY and DEFAULT location
    const defaultLocations = [
      {
        type: "integrations:jitsi",
        credentialId: jitsiCredential.id, // Include the credential ID
      },
    ];

    const DEFAULT_EVENT_TYPES = [
      {
        title: "15 Minute Meeting",
        slug: "15min",
        length: 15,
        locations: defaultLocations,
      },
      {
        title: "30 Minute Meeting",
        slug: "30min",
        length: 30,
        locations: defaultLocations,
      },
      {
        title: "Secret Meeting",
        slug: "secret",
        length: 15,
        hidden: true,
        locations: defaultLocations,
      },
    ];

    // Create event types
    const { EventTypeRepository } = await import("@calcom/lib/server/repository/eventTypeRepository");
    const eventTypeRepo = new EventTypeRepository(prisma);

    const eventTypePromises = DEFAULT_EVENT_TYPES.map(async (eventTypeData) => {
      return await eventTypeRepo.create({
        ...eventTypeData,
        owner: { connect: { id: userId } },
        users: { connect: { id: userId } },
        profileId: user.profiles[0]?.id || null,
      });
    });

    const createdEventTypes = await Promise.all(eventTypePromises);
    console.log(
      "✅ Created default event types with Jitsi Video:",
      createdEventTypes.map((et) => et.title)
    );
  } catch (error) {
    console.error("❌ Error creating default event types:", error);
  }
}

async function installJitsiVideoAppAndSetDefault(userId: number) {
  try {
    console.log("📹 Installing Jitsi Video app and setting as default for user:", userId);

    // Install the app first
    await installJitsiVideoApp(userId);

    // Then set it as the user's default conferencing app
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { metadata: true },
    });

    const currentMetadata = userMetadata.parse(user?.metadata);

    await prisma.user.update({
      where: { id: userId },
      data: {
        metadata: {
          ...currentMetadata,
          defaultConferencingApp: {
            appSlug: "jitsi",
          },
        },
      },
    });

    console.log("✅ Jitsi Video installed and set as default conferencing app");
  } catch (error) {
    console.error("❌ Error setting up Jitsi Video as default:", error);
  }
}

// Helper function to install Jitsi Video app for new users
async function installJitsiVideoApp(userId: number) {
  try {
    console.log("📹 Installing Jitsi Video app for user:", userId);

    // Check if user already has Jitsi Video installed
    const existingCredential = await prisma.credential.findFirst({
      where: {
        userId: userId,
        type: "jitsi_video", // This is the locationType
        appId: "jitsi", // This is the appSlug
      },
    });

    if (existingCredential) {
      console.log("ℹ️ User already has Jitsi Video installed");
      return;
    }

    // Install Jitsi Video app (no credentials needed, just mark it as installed)
    await prisma.credential.create({
      data: {
        type: "jitsi_video", // The location type
        key: {}, // Empty object, no auth needed for Jitsi
        userId: userId,
        appId: "jitsi", // The app slug from your App table
        invalid: false,
      },
    });

    console.log("✅ Jitsi Video app installed successfully");
  } catch (error) {
    console.error("❌ Error installing Jitsi Video app:", error);
    // Don't throw - app installation shouldn't block authentication
  }
}

// Helper function to setup CalDAV calendar using token from auth response
async function setupCalDAVCalendar(userId: number, email: string, authToken: string) {
  try {
    console.log(`🗓️ Setting up CalDAV calendar for user: ${userId}`);

    // Use reusable API helper for CalDAV setup with form data
    const calendarResponse = await makeEmailArrayApiCall(
      "json.php",
      {
        token: authToken,
        action: "getCalcomSetup",
      },
      false,
      true
    ); // useFormData = true for json.php

    if (!calendarResponse.ok) {
      console.error("❌ Failed to setup CalDAV calendar, HTTP status:", calendarResponse.status);
      return;
    }

    const calendarData = await calendarResponse.json();
    console.log("✅ CalDAV calendar response received:", calendarData);

    // Check if the API call was successful
    if (calendarData.returncode !== 1) {
      console.error("❌ CalDAV setup API returned error:", calendarData);
      return;
    }

    // Extract URL and app password from response
    const { url: calendarUrl, appPassword } = calendarData.returndata;

    if (!calendarUrl || !appPassword) {
      console.error("❌ Missing CalDAV credentials in response:", calendarData.returndata);
      return;
    }

    console.log("✅ CalDAV credentials extracted:", { calendarUrl, appPasswordLength: appPassword.length });

    // Now discover available calendars using Cal.com's CalDAV discovery
    let actualCalendarUrl = calendarUrl;

    try {
      console.log("🔍 Discovering CalDAV calendars...");

      // Create account using the same pattern as Cal.com's CalendarService
      const account = await createAccount({
        account: {
          serverUrl: calendarUrl,
          accountType: "caldav",
          credentials: {
            username: email,
            password: appPassword,
          },
        },
        headers: getBasicAuthHeaders({ username: email, password: appPassword }),
      });

      // Fetch calendars using the same method as Cal.com
      const calendars = await fetchCalendars({
        account,
        headers: getBasicAuthHeaders({ username: email, password: appPassword }),
      });

      console.log(
        `📅 Found ${calendars.length} calendar(s):`,
        calendars.map((cal) => ({
          url: cal.url,
          displayName: cal.displayName,
          description: cal.description,
        }))
      );

      if (calendars.length > 0) {
        // Filter calendars that support VEVENT (same as Cal.com does)
        const eventCalendars = calendars.filter((calendar) => calendar.components?.includes("VEVENT"));

        if (eventCalendars.length > 0) {
          // Default to the first event-supporting calendar
          const firstCalendar = eventCalendars[0];
          actualCalendarUrl = firstCalendar.url;
          const displayName =
            typeof firstCalendar.displayName === "string" ? firstCalendar.displayName : "Default Calendar";
          console.log(`✅ Selected first event calendar: ${displayName} at ${actualCalendarUrl}`);
        } else {
          console.log("⚠️ No event-supporting calendars found, using base URL");
        }
      } else {
        console.log("⚠️ No calendars found, using base URL");
      }
    } catch (discoveryError) {
      console.warn("⚠️ Calendar discovery failed, using provided URL:", discoveryError);
      // Fall back to using the provided URL if discovery fails
    }

    // Create calendar credential in Cal.com using Prisma transaction for data integrity
    const result = await prisma.$transaction(async (tx) => {
      // Encrypt the credential key using the same method as Cal.com's Apple Calendar service
      const credentialKey = {
        url: calendarUrl, // Use the base CalDAV URL for credential
        username: email,
        password: appPassword,
      };

      const encryptedKey = symmetricEncrypt(
        JSON.stringify(credentialKey),
        process.env.CALENDSO_ENCRYPTION_KEY || ""
      );

      // Create the credential with encrypted key (same format as manual setup)
      const credential = await tx.credential.create({
        data: {
          type: "caldav_calendar",
          key: encryptedKey, // Now properly encrypted like manual setup
          userId: userId,
          appId: "caldav-calendar",
          invalid: false,
        },
      });

      // Create the destination calendar using the specific calendar URL
      const destinationCalendar = await tx.destinationCalendar.create({
        data: {
          integration: "caldav_calendar",
          externalId: actualCalendarUrl, // Use the specific calendar URL as externalId
          userId: userId,
          credentialId: credential.id,
          primaryEmail: email,
        },
      });

      return { credential, destinationCalendar };
    });

    console.log("✅ CalDAV calendar setup completed using transaction:", {
      credentialId: result.credential.id,
      destinationCalendarId: result.destinationCalendar.id,
      calendarUrl: actualCalendarUrl,
    });

    try {
      await SelectedCalendarRepository.upsert({
        userId: userId,
        integration: "caldav_calendar",
        externalId: actualCalendarUrl,
        credentialId: result.credential.id,
        delegationCredentialId: null,
        eventTypeId: null, // null for user-level calendar selection
      });

      console.log("✅ Calendar enabled for conflict checking");
    } catch (selectedCalendarError) {
      console.error("⚠️ Failed to enable calendar for conflict checking:", selectedCalendarError);
      // Don't throw - calendar is still created, just not enabled for conflicts
    }
  } catch (error) {
    console.error("❌ Error setting up CalDAV calendar:", error);
    // Don't throw error as calendar setup shouldn't block authentication
  }
}

async function tryCustomHttpAuth(credentials: any) {
  if (!process.env.CUSTOM_AUTH_ENDPOINT) {
    return null; // Custom auth not configured
  }
  try {
    console.log("🔄 Trying custom HTTP auth for:", credentials.email);
    const authResponse = await makeEmailArrayApiCall(
      "publicauth.php",
      {
        email: credentials.email,
        password: credentials.password,
        totpCode: credentials.totpCode,
      },
      true
    ); // Include auth header for publicauth.php

    if (!authResponse.ok) {
      console.log("❌ Custom auth failed, status:", authResponse.status);
      return null; // Fall back to Cal.com auth
    }
    const authData = await authResponse.json();
    console.log("✅ Custom auth response:", authData);
    // Handle 2FA requirement
    if (!authData.authenticated && authData.requires2FA && !credentials.totpCode) {
      console.log("🔐 Custom auth requires 2FA");
      throw new Error(ErrorCode.SecondFactorRequired);
    }
    // Handle invalid 2FA code
    if (!authData.authenticated && authData.error === "Invalid 2FA code") {
      console.log("❌ Invalid 2FA code");
      throw new Error(ErrorCode.IncorrectTwoFactorCode);
    }
    // If not authenticated, fall back to Cal.com auth
    if (!authData.authenticated) {
      console.log("❌ Custom auth not authenticated, falling back");
      return null;
    }
    console.log("🎉 Custom auth successful! Processing user...");
    // Check rate limiting
    await checkRateLimitAndThrowError({
      identifier: credentials.email,
    });
    // Check if user exists in Cal.com database
    const userRepo = new UserRepository(prisma);
    let user = await userRepo.findByEmailAndIncludeProfilesAndPassword({
      email: credentials.email,
    });

    let isNewUser = false;
    // Create user if they don't exist (auto-provisioning)
    if (!user) {
      console.log(`🔨 Creating new user for email: ${credentials.email}`);
      isNewUser = true;

      try {
        // Generate unique username for new user
        const uniqueUsername = await generateAvailableUsername(credentials.email);
        console.log(`🎯 Generated unique username: ${uniqueUsername}`);

        // Create user using UserRepository for proper type handling
        await userRepo.create({
          email: credentials.email,
          name: authData.user.name || credentials.email.split("@")[0],
          username: uniqueUsername, // Use our generated unique username
          identityProvider: IdentityProvider.SAML,
          completedOnboarding: true,
          emailVerified: new Date(),
          organizationId: null, // No organization for individual users
          locked: false, // Don't lock new users
          creationSource: CreationSource.WEBAPP, // You'll need to import this enum value
        });

        // Refetch user with all required fields
        user = await userRepo.findByEmailAndIncludeProfilesAndPassword({
          email: credentials.email,
        });
        console.log(`✅ Successfully created user: ${user?.id} with username: ${uniqueUsername}`);
      } catch (createError) {
        if (createError instanceof Error) {
          console.error("❌ Error creating user:", createError.message);
        }
        throw new Error(ErrorCode.InternalServerError);
      }
    } else {
      console.log(`✅ Found existing user: ${user.id}`);
    }

    if (!user) {
      throw new Error(ErrorCode.InternalServerError);
    }

    // Setup CalDAV calendar and event types for new users only
    if (isNewUser && authData.token) {
      console.log("🔄 Setting up CalDAV calendar and event types for new user...");
      // Run setup in background to avoid blocking authentication
      setImmediate(async () => {
        await setupCalDAVCalendar(user.id, credentials.email, authData.token);
        await installJitsiVideoAppAndSetDefault(user.id);
        await createDefaultEventTypes(user.id);
      });
    } else if (isNewUser && !authData.token) {
      console.log("⚠️ No token available for CalDAV setup, skipping calendar configuration");
      // Still create event types even without CalDAV
      setImmediate(() => {
        createDefaultEventTypes(user.id);
      });
    }

    // Check if user is locked
    if (user.locked) {
      throw new Error(ErrorCode.UserAccountLocked);
    }
    // Check if user belongs to active teams
    const hasActiveTeams = checkIfUserBelongsToActiveTeam(user);
    console.log("🎉 Custom auth complete! Returning user object");
    return {
      id: user.id,
      username: user.username,
      email: user.email,
      name: user.name,
      role: user.role,
      belongsToActiveTeam: hasActiveTeams,
      locale: user.locale,
      profile: user.allProfiles[0],
      createdDate: user.createdDate,
    };
  } catch (error) {
    if (error instanceof Error) {
      console.log("❌ Custom auth error:", error.message);

      // 🎯 KEY FIX: Allow 2FA and auth errors to bubble up to NextAuth
      if (
        error.message === ErrorCode.SecondFactorRequired ||
        error.message === ErrorCode.IncorrectTwoFactorCode ||
        error.message === ErrorCode.UserAccountLocked ||
        error.message === ErrorCode.IncorrectPassword ||
        error.message === ErrorCode.InternalServerError ||
        error.message === ErrorCode.ThirdPartyIdentityProviderEnabled
      ) {
        throw error; // Re-throw these so NextAuth handles them properly
      }
    }
    // For unexpected errors, log and throw a generic error
    console.error("Unexpected auth error:", error);
    throw new Error(ErrorCode.InternalServerError);
  }
}

const providers: Provider[] = [
  CredentialsProvider({
    id: "credentials",
    name: "Cal.com",
    type: "credentials",
    credentials: {
      email: { label: "Email Address", type: "email", placeholder: "john.doe@example.com" },
      password: { label: "Password", type: "password", placeholder: "Your super secure password" },
      totpCode: { label: "Two-factor Code", type: "input", placeholder: "Code from authenticator app" },
      backupCode: { label: "Backup Code", type: "input", placeholder: "Two-factor backup code" },
    },
    async authorize(credentials) {
      log.debug("CredentialsProvider:credentials:authorize", safeStringify({ credentials }));
      if (!credentials) {
        console.error(`For some reason credentials are missing`);
        throw new Error(ErrorCode.InternalServerError);
      }

      // TRY CUSTOM HTTP AUTH FIRST
      const customAuthResult = await tryCustomHttpAuth(credentials);
      if (customAuthResult) {
        return customAuthResult;
      }

      // FALLBACK TO ORIGINAL CAL.COM AUTH
      console.log("🔄 Falling back to Cal.com native authentication");

      const userRepo = new UserRepository(prisma);
      const user = await userRepo.findByEmailAndIncludeProfilesAndPassword({
        email: credentials.email,
      });
      // Don't leak information about it being username or password that is invalid
      if (!user) {
        throw new Error(ErrorCode.IncorrectEmailPassword);
      }

      // Locked users cannot login
      if (user.locked) {
        throw new Error(ErrorCode.UserAccountLocked);
      }

      await checkRateLimitAndThrowError({
        identifier: hashEmail(user.email),
      });

      if (!user.password?.hash && user.identityProvider !== IdentityProvider.CAL && !credentials.totpCode) {
        throw new Error(ErrorCode.IncorrectEmailPassword);
      }
      if (!user.password?.hash && user.identityProvider == IdentityProvider.CAL) {
        throw new Error(ErrorCode.IncorrectEmailPassword);
      }

      if (user.password?.hash && !credentials.totpCode) {
        if (!user.password?.hash) {
          throw new Error(ErrorCode.IncorrectEmailPassword);
        }
        const isCorrectPassword = await verifyPassword(credentials.password, user.password.hash);
        if (!isCorrectPassword) {
          throw new Error(ErrorCode.IncorrectEmailPassword);
        }
      }

      if (user.twoFactorEnabled && credentials.backupCode) {
        if (!process.env.CALENDSO_ENCRYPTION_KEY) {
          console.error("Missing encryption key; cannot proceed with backup code login.");
          throw new Error(ErrorCode.InternalServerError);
        }

        if (!user.backupCodes) throw new Error(ErrorCode.MissingBackupCodes);

        const backupCodes = JSON.parse(
          symmetricDecrypt(user.backupCodes, process.env.CALENDSO_ENCRYPTION_KEY)
        );

        // check if user-supplied code matches one
        const index = backupCodes.indexOf(credentials.backupCode.replaceAll("-", ""));
        if (index === -1) throw new Error(ErrorCode.IncorrectBackupCode);

        // delete verified backup code and re-encrypt remaining
        backupCodes[index] = null;
        await prisma.user.update({
          where: {
            id: user.id,
          },
          data: {
            backupCodes: symmetricEncrypt(JSON.stringify(backupCodes), process.env.CALENDSO_ENCRYPTION_KEY),
          },
        });
      } else if (user.twoFactorEnabled) {
        if (!credentials.totpCode) {
          throw new Error(ErrorCode.SecondFactorRequired);
        }

        if (!user.twoFactorSecret) {
          console.error(`Two factor is enabled for user ${user.id} but they have no secret`);
          throw new Error(ErrorCode.InternalServerError);
        }

        if (!process.env.CALENDSO_ENCRYPTION_KEY) {
          console.error(`"Missing encryption key; cannot proceed with two factor login."`);
          throw new Error(ErrorCode.InternalServerError);
        }

        const secret = symmetricDecrypt(user.twoFactorSecret, process.env.CALENDSO_ENCRYPTION_KEY);
        if (secret.length !== 32) {
          console.error(
            `Two factor secret decryption failed. Expected key with length 32 but got ${secret.length}`
          );
          throw new Error(ErrorCode.InternalServerError);
        }

        const isValidToken = (await import("@calcom/lib/totp")).totpAuthenticatorCheck(
          credentials.totpCode,
          secret
        );
        if (!isValidToken) {
          throw new Error(ErrorCode.IncorrectTwoFactorCode);
        }
      }
      // Check if the user you are logging into has any active teams
      const hasActiveTeams = checkIfUserBelongsToActiveTeam(user);

      // authentication success- but does it meet the minimum password requirements?
      const validateRole = (role: UserPermissionRole) => {
        // User's role is not "ADMIN"
        if (role !== "ADMIN") return role;
        // User's identity provider is not "CAL"
        if (user.identityProvider !== IdentityProvider.CAL) return role;

        if (process.env.NEXT_PUBLIC_IS_E2E) {
          console.warn("E2E testing is enabled, skipping password and 2FA requirements for Admin");
          return role;
        }

        // User's password is valid and two-factor authentication is enabled
        if (isPasswordValid(credentials.password, false, true) && user.twoFactorEnabled) return role;
        // Code is running in a development environment
        if (isENVDev) return role;
        // By this point it is an ADMIN without valid security conditions
        return "INACTIVE_ADMIN";
      };

      return {
        id: user.id,
        username: user.username,
        email: user.email,
        name: user.name,
        role: validateRole(user.role),
        belongsToActiveTeam: hasActiveTeams,
        locale: user.locale,
        profile: user.allProfiles[0],
        createdDate: user.createdDate,
      };
    },
  }),
  ImpersonationProvider,
];

if (IS_GOOGLE_LOGIN_ENABLED) {
  providers.push(
    GoogleProvider({
      clientId: GOOGLE_CLIENT_ID,
      clientSecret: GOOGLE_CLIENT_SECRET,
      allowDangerousEmailAccountLinking: true,
      authorization: {
        params: {
          scope: [...GOOGLE_OAUTH_SCOPES, ...GOOGLE_CALENDAR_SCOPES].join(" "),
          access_type: "offline",
          prompt: "consent",
        },
      },
    })
  );
}

if (isSAMLLoginEnabled) {
  providers.push({
    id: "saml",
    name: "BoxyHQ",
    type: "oauth",
    version: "2.0",
    checks: ["pkce", "state"],
    authorization: {
      url: `${WEBAPP_URL}/api/auth/saml/authorize`,
      params: {
        scope: "",
        response_type: "code",
        provider: "saml",
      },
    },
    token: {
      url: `${WEBAPP_URL}/api/auth/saml/token`,
      params: { grant_type: "authorization_code" },
    },
    userinfo: `${WEBAPP_URL}/api/auth/saml/userinfo`,
    profile: async (profile: {
      id?: number;
      firstName?: string;
      lastName?: string;
      email?: string;
      locale?: string;
    }) => {
      log.debug("BoxyHQ:profile", safeStringify({ profile }));
      const userRepo = new UserRepository(prisma);
      const user = await userRepo.findByEmailAndIncludeProfilesAndPassword({
        email: profile.email || "",
      });
      return {
        id: profile.id || 0,
        firstName: profile.firstName || "",
        lastName: profile.lastName || "",
        email: profile.email || "",
        name: `${profile.firstName || ""} ${profile.lastName || ""}`.trim(),
        email_verified: true,
        locale: profile.locale,
        ...(user ? { profile: user.allProfiles[0] } : {}),
      };
    },
    options: {
      clientId: "dummy",
      clientSecret: clientSecretVerifier,
    },
    allowDangerousEmailAccountLinking: true,
  });

  // Idp initiated login
  providers.push(
    CredentialsProvider({
      id: "saml-idp",
      name: "IdP Login",
      credentials: {
        code: {},
      },
      async authorize(credentials) {
        log.debug("CredentialsProvider:saml-idp:authorize", safeStringify({ credentials }));
        if (!credentials) {
          return null;
        }

        const { code } = credentials;

        if (!code) {
          return null;
        }

        const { oauthController } = await (await import("@calcom/features/ee/sso/lib/jackson")).default();

        // Fetch access token
        const { access_token } = await oauthController.token({
          code,
          grant_type: "authorization_code",
          redirect_uri: `${process.env.NEXTAUTH_URL}`,
          client_id: "dummy",
          client_secret: clientSecretVerifier,
        });

        if (!access_token) {
          return null;
        }
        // Fetch user info
        const userInfo = await oauthController.userInfo(access_token);

        if (!userInfo) {
          return null;
        }

        const { id, firstName, lastName } = userInfo;
        const email = userInfo.email.toLowerCase();
        const userRepo = new UserRepository(prisma);
        let user = !email ? undefined : await userRepo.findByEmailAndIncludeProfilesAndPassword({ email });
        if (!user) {
          const hostedCal = Boolean(HOSTED_CAL_FEATURES);
          if (hostedCal && email) {
            const domain = getDomainFromEmail(email);
            const org = await OrganizationRepository.getVerifiedOrganizationByAutoAcceptEmailDomain(domain);
            if (org) {
              const createUsersAndConnectToOrgProps = {
                emailsToCreate: [email],
                identityProvider: IdentityProvider.SAML,
                identityProviderId: email,
              };
              await createUsersAndConnectToOrg({
                createUsersAndConnectToOrgProps,
                org,
              });
              user = await userRepo.findByEmailAndIncludeProfilesAndPassword({
                email: email,
              });
            }
          }
          if (!user) throw new Error(ErrorCode.UserNotFound);
        }
        const [userProfile] = user?.allProfiles;
        return {
          id: id as unknown as number,
          firstName,
          lastName,
          email,
          name: `${firstName} ${lastName}`.trim(),
          email_verified: true,
          profile: userProfile,
        };
      },
    })
  );
}

providers.push(
  EmailProvider({
    type: "email",
    maxAge: 10 * 60 * 60, // Magic links are valid for 10 min only
    // Here we setup the sendVerificationRequest that calls the email template with the identifier (email) and token to verify.
    sendVerificationRequest: async (props) => (await import("./sendVerificationRequest")).default(props),
  })
);

function isNumber(n: string) {
  return !isNaN(parseFloat(n)) && !isNaN(+n);
}

const calcomAdapter = CalComAdapter(prisma);

const mapIdentityProvider = (providerName: string) => {
  switch (providerName) {
    case "saml-idp":
    case "saml":
      return IdentityProvider.SAML;
    default:
      return IdentityProvider.GOOGLE;
  }
};

export const getOptions = ({
  getDubId,
}: {
  /** so we can extract the Dub cookie in both pages and app routers */
  getDubId: () => string | undefined;
}): AuthOptions => ({
  // eslint-disable-next-line @typescript-eslint/ban-ts-comment
  // @ts-ignore
  adapter: calcomAdapter,
  session: {
    strategy: "jwt",
  },
  jwt: {
    // decorate the native JWT encode function
    // Impl. detail: We don't pass through as this function is called with encode/decode functions.
    encode: async ({ token, maxAge, secret }) => {
      log.debug("jwt:encode", safeStringify({ token, maxAge }));
      if (token?.sub && isNumber(token.sub)) {
        const user = await prisma.user.findFirst({
          where: { id: Number(token.sub) },
          select: { metadata: true },
        });
        // if no user is found, we still don't want to crash here.
        if (user) {
          const metadata = userMetadata.parse(user.metadata);
          if (metadata?.sessionTimeout) {
            maxAge = metadata.sessionTimeout * 60;
          }
        }
      }
      return encode({ secret, token, maxAge });
    },
  },
  cookies: defaultCookies(WEBAPP_URL?.startsWith("https://")),
  pages: {
    signIn: "/auth/login",
    signOut: `${process.env.NEXT_PUBLIC_BASE_PATH}/auth/logout`,
    error: "/auth/error", // Error code passed in query string as ?error=
    verifyRequest: "/auth/verify",
    // newUser: "/auth/new", // New users will be directed here on first sign in (leave the property out if not of interest)
  },
  providers,
  callbacks: {
    async jwt({
      // Always available but with a little difference in value
      token,
      // Available only in case of signIn, signUp or useSession().update call.
      trigger,
      // Available when useSession().update is called. The value will be the POST data
      session,
      // Available only in the first call once the user signs in. Not available in subsequent calls
      user,
      // Available only in the first call once the user signs in. Not available in subsequent calls
      account,
    }) {
      log.debug("callbacks:jwt", safeStringify({ token, user, account, trigger, session }));
      // The data available in 'session' depends on what data was supplied in update method call of session
      if (trigger === "update") {
        return {
          ...token,
          profileId: session?.profileId ?? token.profileId ?? null,
          upId: session?.upId ?? token.upId ?? null,
          locale: session?.locale ?? token.locale ?? "en",
          name: session?.name ?? token.name,
          username: session?.username ?? token.username,
          email: session?.email ?? token.email,
        } as JWT;
      }
      const autoMergeIdentities = async () => {
        const existingUser = await prisma.user.findFirst({
          // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
          where: { email: token.email! },
          select: {
            id: true,
            username: true,
            avatarUrl: true,
            name: true,
            email: true,
            role: true,
            locale: true,
            movedToProfileId: true,
            teams: {
              include: {
                team: true,
              },
            },
          },
        });

        if (!existingUser) {
          return token;
        }

        // Check if the existingUser has any active teams
        const belongsToActiveTeam = checkIfUserBelongsToActiveTeam(existingUser);
        const { teams: _teams, ...existingUserWithoutTeamsField } = existingUser;
        const allProfiles = await ProfileRepository.findAllProfilesForUserIncludingMovedUser(existingUser);
        log.debug(
          "callbacks:jwt:autoMergeIdentities",
          safeStringify({
            allProfiles,
          })
        );
        const { upId } = determineProfile({ profiles: allProfiles, token });

        const profile = await ProfileRepository.findByUpId(upId);
        if (!profile) {
          throw new Error("Profile not found");
        }

        const profileOrg = profile?.organization;
        let orgRole: MembershipRole | undefined;
        // Get users role of org
        if (profileOrg) {
          const membership = await prisma.membership.findUnique({
            where: {
              userId_teamId: {
                teamId: profileOrg.id,
                userId: existingUser.id,
              },
            },
          });
          orgRole = membership?.role;
        }

        return {
          ...existingUserWithoutTeamsField,
          ...token,
          profileId: profile.id,
          upId,
          belongsToActiveTeam,
          orgAwareUsername: profileOrg ? profile.username : existingUser.username,
          // All organizations in the token would be too big to store. It breaks the sessions request.
          // So, we just set the currently switched organization only here.
          // platform org user don't need profiles nor domains
          org:
            profileOrg && !profileOrg.isPlatform
              ? {
                  id: profileOrg.id,
                  name: profileOrg.name,
                  slug: profileOrg.slug ?? profileOrg.requestedSlug ?? "",
                  logoUrl: profileOrg.logoUrl,
                  fullDomain: getOrgFullOrigin(profileOrg.slug ?? profileOrg.requestedSlug ?? ""),
                  domainSuffix: subdomainSuffix(),
                  role: orgRole as MembershipRole, // It can't be undefined if we have a profileOrg
                }
              : null,
        } as JWT;
      };
      if (!user) {
        return await autoMergeIdentities();
      }
      if (!account) {
        return token;
      }
      if (account.type === "credentials") {
        log.debug("callbacks:jwt:accountType:credentials", safeStringify({ account }));
        // return token if credentials,saml-idp
        if (account.provider === "saml-idp") {
          return { ...token, upId: user.profile?.upId ?? token.upId ?? null } as JWT;
        }
        // any other credentials, add user info
        return {
          ...token,
          id: user.id,
          name: user.name,
          username: user.username,
          orgAwareUsername: user?.org ? user.profile?.username : user.username,
          email: user.email,
          role: user.role,
          impersonatedBy: user.impersonatedBy,
          belongsToActiveTeam: user?.belongsToActiveTeam,
          org: user?.org,
          locale: user?.locale,
          profileId: user.profile?.id ?? token.profileId ?? null,
          upId: user.profile?.upId ?? token.upId ?? null,
        } as JWT;
      }

      // The arguments above are from the provider so we need to look up the
      // user based on those values in order to construct a JWT.
      if (account.type === "oauth") {
        log.debug("callbacks:jwt:accountType:oauth", safeStringify({ account }));
        if (!account.provider || !account.providerAccountId) {
          return { ...token, upId: user.profile?.upId ?? token.upId ?? null } as JWT;
        }
        const idP = account.provider === "saml" ? IdentityProvider.SAML : IdentityProvider.GOOGLE;

        const existingUser = await prisma.user.findFirst({
          where: {
            AND: [
              {
                identityProvider: idP,
              },
              {
                identityProviderId: account.providerAccountId,
              },
            ],
          },
        });

        if (!existingUser) {
          return await autoMergeIdentities();
        }

        const grantedScopes = account.scope?.split(" ") ?? [];
        if (
          account.provider === "google" &&
          !(await CredentialRepository.findFirstByAppIdAndUserId({
            userId: user.id as number,
            appId: "google-calendar",
          })) &&
          GOOGLE_CALENDAR_SCOPES.every((scope) => grantedScopes.includes(scope))
        ) {
          // Installing Google Calendar by default
          const credentialkey = {
            access_token: account.access_token,
            refresh_token: account.refresh_token,
            id_token: account.id_token,
            token_type: account.token_type,
            expires_at: account.expires_at,
          };
          const gcalCredential = await CredentialRepository.create({
            userId: user.id as number,
            key: credentialkey,
            appId: "google-calendar",
            type: "google_calendar",
          });
          const gCalService = new GoogleCalendarService({
            ...gcalCredential,
            user: null,
            delegatedTo: null,
          });

          if (
            !(await CredentialRepository.findFirstByUserIdAndType({
              userId: user.id as number,
              type: "google_video",
            }))
          ) {
            await CredentialRepository.create({
              type: "google_video",
              key: {},
              userId: user.id as number,
              appId: "google-meet",
            });
          }

          const oAuth2Client = new OAuth2Client(GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET);
          oAuth2Client.setCredentials(credentialkey);
          const calendar = new calendar_v3.Calendar({
            auth: oAuth2Client,
          });
          const primaryCal = await gCalService.getPrimaryCalendar(calendar);
          if (primaryCal?.id) {
            await gCalService.createSelectedCalendar({
              externalId: primaryCal.id,
              userId: user.id as number,
            });
          }
          await updateProfilePhotoGoogle(oAuth2Client, user.id as number);
        }
        const allProfiles = await ProfileRepository.findAllProfilesForUserIncludingMovedUser(existingUser);
        const { upId } = determineProfile({ profiles: allProfiles, token });
        log.debug("callbacks:jwt:accountType:oauth:existingUser", safeStringify({ existingUser, upId }));
        return {
          ...token,
          upId,
          id: existingUser.id,
          name: existingUser.name,
          username: existingUser.username,
          email: existingUser.email,
          role: existingUser.role,
          impersonatedBy: token.impersonatedBy,
          belongsToActiveTeam: token?.belongsToActiveTeam as boolean,
          org: token?.org,
          orgAwareUsername: token.orgAwareUsername,
          locale: existingUser.locale,
        } as JWT;
      }

      if (account.type === "email") {
        return await autoMergeIdentities();
      }

      log.info(
        "callbacks:jwt:accountType:unknown",
        safeStringify({ accountType: account.type, accountProvider: account.provider })
      );
      return token;
    },
    async session({ session, token, user }) {
      log.debug("callbacks:session - Session callback called", safeStringify({ session, token, user }));
      const deploymentRepo = new DeploymentRepository(prisma);
      const licenseKeyService = await LicenseKeySingleton.getInstance(deploymentRepo);
      const hasValidLicense = await licenseKeyService.checkLicense();
      const profileId = token.profileId;
      const calendsoSession: Session = {
        ...session,
        profileId,
        upId: token.upId || session.upId,
        hasValidLicense,
        user: {
          ...session.user,
          id: token.id as number,
          name: token.name,
          username: token.username as string,
          orgAwareUsername: token.orgAwareUsername,
          role: token.role as UserPermissionRole,
          impersonatedBy: token.impersonatedBy,
          belongsToActiveTeam: token?.belongsToActiveTeam as boolean,
          org: token?.org,
          locale: token.locale,
        },
      };
      return calendsoSession;
    },
    async signIn(params) {
      const {
        /**
         * Available when Credentials provider is used - Has the value returned by authorize callback
         */
        user,
        /**
         * Available when Credentials provider is used - Has the value submitted as the body of the HTTP POST submission
         */
        profile,
        account,
      } = params;

      log.debug("callbacks:signin", safeStringify(params));

      if (account?.provider === "email") {
        return true;
      }
      // In this case we've already verified the credentials in the authorize
      // callback so we can sign the user in.
      // Only if provider is not saml-idp
      if (account?.provider !== "saml-idp") {
        if (account?.type === "credentials") {
          return true;
        }

        if (account?.type !== "oauth") {
          return false;
        }
      }
      if (!user.email) {
        return false;
      }

      if (!user.name) {
        return false;
      }
      if (account?.provider) {
        const idP: IdentityProvider = mapIdentityProvider(account.provider);
        // eslint-disable-next-line @typescript-eslint/ban-ts-comment
        // @ts-ignore-error TODO validate email_verified key on profile
        user.email_verified = user.email_verified || !!user.emailVerified || profile.email_verified;

        if (!user.email_verified) {
          log.error("Attention: SAML/Google User email is not verified in the IdP", safeStringify({ user }));
          return "/auth/error?error=unverified-email";
        }

        let existingUser = await prisma.user.findFirst({
          include: {
            accounts: {
              where: {
                provider: account.provider,
              },
            },
          },
          where: {
            identityProvider: idP,
            identityProviderId: account.providerAccountId,
          },
        });

        /* --- START FIX LEGACY ISSUE WHERE 'identityProviderId' was accidentally set to userId --- */
        if (!existingUser) {
          existingUser = await prisma.user.findFirst({
            include: {
              accounts: {
                where: {
                  provider: account.provider,
                },
              },
            },
            where: {
              identityProvider: idP,
              identityProviderId: String(user.id),
            },
          });
          if (existingUser) {
            await prisma.user.update({
              where: {
                id: existingUser?.id,
              },
              data: {
                identityProviderId: account.providerAccountId,
              },
            });
          }
        }
        /* --- END FIXES LEGACY ISSUE WHERE 'identityProviderId' was accidentally set to userId --- */
        if (existingUser) {
          // In this case there's an existing user and their email address
          // hasn't changed since they last logged in.
          if (existingUser.email === user.email) {
            try {
              // If old user without Account entry we link their google account
              if (existingUser.accounts.length === 0) {
                const linkAccountWithUserData = {
                  ...account,
                  userId: existingUser.id,
                  providerEmail: user.email,
                };
                await calcomAdapter.linkAccount(linkAccountWithUserData);
              }
            } catch (error) {
              if (error instanceof Error) {
                log.error("Error while linking account of already existing user", safeStringify(error));
              }
            }
            if (existingUser.twoFactorEnabled && existingUser.identityProvider === idP) {
              return loginWithTotp(existingUser.email);
            } else {
              return true;
            }
          }

          // If the email address doesn't match, check if an account already exists
          // with the new email address. If it does, for now we return an error. If
          // not, update the email of their account and log them in.
          const userWithNewEmail = await prisma.user.findFirst({
            where: { email: user.email },
          });

          if (!userWithNewEmail) {
            await prisma.user.update({ where: { id: existingUser.id }, data: { email: user.email } });
            if (existingUser.twoFactorEnabled) {
              return loginWithTotp(existingUser.email);
            } else {
              return true;
            }
          } else {
            return "/auth/error?error=new-email-conflict";
          }
        }

        // If there's no existing user for this identity provider and id, create
        // a new account. If an account already exists with the incoming email
        // address return an error for now.

        const existingUserWithEmail = await prisma.user.findFirst({
          where: {
            email: {
              equals: user.email,
              mode: "insensitive",
            },
          },
          include: {
            password: true,
          },
        });

        if (existingUserWithEmail) {
          // if self-hosted then we can allow auto-merge of identity providers if email is verified
          if (
            !hostedCal &&
            existingUserWithEmail.emailVerified &&
            existingUserWithEmail.identityProvider !== IdentityProvider.CAL
          ) {
            if (existingUserWithEmail.twoFactorEnabled) {
              return loginWithTotp(existingUserWithEmail.email);
            } else {
              return true;
            }
          }

          // check if user was invited
          if (
            !existingUserWithEmail.password?.hash &&
            !existingUserWithEmail.emailVerified &&
            !existingUserWithEmail.username
          ) {
            await prisma.user.update({
              where: {
                email: existingUserWithEmail.email,
              },
              data: {
                // update the email to the IdP email
                email: user.email,
                // Slugify the incoming name and append a few random characters to
                // prevent conflicts for users with the same name.
                username: getOrgUsernameFromEmail(user.name, getDomainFromEmail(user.email)),
                emailVerified: new Date(Date.now()),
                name: user.name,
                identityProvider: idP,
                identityProviderId: account.providerAccountId,
              },
            });

            if (existingUserWithEmail.twoFactorEnabled) {
              return loginWithTotp(existingUserWithEmail.email);
            } else {
              return true;
            }
          }

          // User signs up with email/password and then tries to login with Google/SAML using the same email
          if (
            existingUserWithEmail.identityProvider === IdentityProvider.CAL &&
            (idP === IdentityProvider.GOOGLE || idP === IdentityProvider.SAML)
          ) {
            await prisma.user.update({
              where: { email: existingUserWithEmail.email },
              // also update email to the IdP email
              data: {
                email: user.email.toLowerCase(),
                identityProvider: idP,
                identityProviderId: account.providerAccountId,
              },
            });

            if (existingUserWithEmail.twoFactorEnabled) {
              return loginWithTotp(existingUserWithEmail.email);
            } else {
              return true;
            }
          } else if (existingUserWithEmail.identityProvider === IdentityProvider.CAL) {
            return `/auth/error?error=wrong-provider&provider=${existingUserWithEmail.identityProvider}`;
          } else if (
            existingUserWithEmail.identityProvider === IdentityProvider.GOOGLE &&
            idP === IdentityProvider.SAML
          ) {
            await prisma.user.update({
              where: { email: existingUserWithEmail.email },
              // also update email to the IdP email
              data: {
                email: user.email.toLowerCase(),
                identityProvider: idP,
                identityProviderId: account.providerAccountId,
              },
            });

            if (existingUserWithEmail.twoFactorEnabled) {
              return loginWithTotp(existingUserWithEmail.email);
            } else {
              return true;
            }
          }
          return `/auth/error?error=wrong-provider&provider=${existingUserWithEmail.identityProvider}`;
        }

        // Associate with organization if enabled by flag and idP is Google (for now)
        const { orgUsername, orgId } = await checkIfUserShouldBelongToOrg(idP, user.email);

        try {
          const newUser = await prisma.user.create({
            data: {
              // Slugify the incoming name and append a few random characters to
              // prevent conflicts for users with the same name.
              username: orgId ? slugify(orgUsername) : usernameSlug(user.name),
              emailVerified: new Date(Date.now()),
              name: user.name,
              ...(user.image && { avatarUrl: user.image }),
              email: user.email,
              identityProvider: idP,
              identityProviderId: account.providerAccountId,
              ...(orgId && {
                verified: true,
                organization: { connect: { id: orgId } },
                teams: {
                  create: { role: MembershipRole.MEMBER, accepted: true, team: { connect: { id: orgId } } },
                },
              }),
              creationSource: CreationSource.WEBAPP,
            },
          });
          const linkAccountNewUserData = { ...account, userId: newUser.id, providerEmail: user.email };
          await calcomAdapter.linkAccount(linkAccountNewUserData);

          if (account.twoFactorEnabled) {
            return loginWithTotp(newUser.email);
          } else {
            return true;
          }
        } catch (err) {
          log.error("Error creating a new user", err);
          return `/auth/error?error=user-creation-error`;
        }
      }

      return false;
    },
    /**
     * Used to handle the navigation right after successful login or logout
     */
    async redirect({ url, baseUrl }) {
      // Allows relative callback URLs
      if (url.startsWith("/")) return `${baseUrl}${url}`;
      // Allows callback URLs on the same domain
      else if (new URL(url).hostname === new URL(WEBAPP_URL).hostname) return url;
      return baseUrl;
    },
  },
  events: {
    async signIn(message) {
      /* only run this code if:
         - it's a hosted cal account
         - DUB_API_KEY is configured
         - it's a new user
      */
      const user = message.user as User & {
        username: string;
        createdDate: string;
      };
      // check if the user was created in the last 10 minutes
      // this is a workaround – in the future once we move to use the Account model in the DB
      // we should use NextAuth's isNewUser flag instead: https://next-auth.js.org/configuration/events#signin
      const isNewUser = new Date(user.createdDate) > new Date(Date.now() - 10 * 60 * 1000);
      if ((isENVDev || IS_CALCOM) && isNewUser) {
        if (process.env.DUB_API_KEY) {
          const clickId = getDubId();
          // check if there's a clickId (dub_id) cookie set by @dub/analytics
          if (clickId) {
            // here we use waitUntil – meaning this code will run async to not block the main thread
            waitUntil(
              // if so, send a lead event to Dub
              // @see https://d.to/conversions/next-auth
              dub.track.lead({
                clickId,
                eventName: "Sign Up",
                externalId: user.id.toString(),
                customerName: user.name,
                customerEmail: user.email,
                customerAvatar: user.image,
              })
            );
          }
        }
      }
    },
  },
});

/**
 * Identifies the profile the user should be logged into.
 */
const determineProfile = ({
  token,
  profiles,
}: {
  token: JWT;
  profiles: { id: number | null; upId: string }[];
}) => {
  // If profile switcher is disabled, we can only show the first profile.
  if (!ENABLE_PROFILE_SWITCHER) {
    return profiles[0];
  }

  if (token.upId) {
    // Otherwise use what's in the token
    return { profileId: token.profileId, upId: token.upId as string };
  }

  // If there is just one profile it has to be the one we want to log into.
  return profiles[0];
};
