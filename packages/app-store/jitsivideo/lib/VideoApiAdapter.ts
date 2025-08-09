import { v4 as uuidv4 } from "uuid";

import type { CalendarEvent } from "@calcom/types/Calendar";
import type { PartialReference } from "@calcom/types/EventManager";
import type { VideoApiAdapter, VideoCallData } from "@calcom/types/VideoApiAdapter";

import getAppKeysFromSlug from "../../_utils/getAppKeysFromSlug";
import { metadata } from "../_metadata";

function generateRoomId(): string {
  // Generate two UUIDs and combine them, then take alphanumeric chars
  const uuid1 = uuidv4().replace(/-/g, "");
  const uuid2 = uuidv4().replace(/-/g, "");
  const combined = (uuid1 + uuid2).replace(/[^a-zA-Z0-9]/g, "");

  // Take first 32 characters
  return combined.substring(0, 32);
}

const JitsiVideoApiAdapter = (): VideoApiAdapter => {
  return {
    getAvailability: () => {
      return Promise.resolve([]);
    },
    createMeeting: async (eventData: CalendarEvent): Promise<VideoCallData> => {
      const appKeys = await getAppKeysFromSlug(metadata.slug);

      const meetingPattern = (appKeys.jitsiPathPattern as string) || "{uuid}";
      const hostUrl = (appKeys.jitsiHost as string) || "https://meet.pingmeet.net";

      const roomId = generateRoomId();

      // Create room name (you can customize this)
      const roomName = eventData.title || `${eventData.title}: Meeting with ${eventData.organizer.name}`;

      // Base64 encode the room name
      const encodedRoomName = Buffer.from(roomName).toString("base64");

      // Generate your custom URL format
      const meetingUrl = `${hostUrl}/publicauth/?roomId=${roomId}&roomName=${encodedRoomName}`;

      return Promise.resolve({
        type: metadata.type,
        id: roomId,
        password: "",
        url: `${hostUrl}/publicauth/?roomId=${roomId}&roomName=${encodedRoomName}`,
      });
    },
    deleteMeeting: async (): Promise<void> => {
      Promise.resolve();
    },
    updateMeeting: (bookingRef: PartialReference): Promise<VideoCallData> => {
      return Promise.resolve({
        type: "jitsi_video",
        id: bookingRef.meetingId as string,
        password: bookingRef.meetingPassword as string,
        url: bookingRef.meetingUrl as string,
      });
    },
  };
};

export default JitsiVideoApiAdapter;
