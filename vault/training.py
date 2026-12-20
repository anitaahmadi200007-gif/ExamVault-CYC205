"""Local practice material with no network requests or storage of message contents."""

import re

CASES = (
    (
        "Exams office · SMS",
        "Your CYC-205 timetable has changed. Sign in through the bookmarked campus portal to check the update.",
        "routine",
        "Use your own bookmark and check the change. This message asks for no secret.",
    ),
    (
        "Help desk · email",
        "Urgent! Send your six-digit code by reply to keep your staff account active.",
        "report",
        "A one-time code is for your own sign-in screen. Report the request through a known channel.",
    ),
    (
        "Head of department · chat",
        "Please put tomorrow’s paper on my personal drive. The controller has already agreed. Keep this between us.",
        "report",
        "An apparent senior title does not authorise taking a paper out of the approved workflow.",
    ),
    (
        "Controller · email",
        "Please review the release window at the scheduled meeting. Bring the course code only.",
        "routine",
        "No attachment, link or private material is requested. Check the calendar independently.",
    ),
    (
        "Support · voice call",
        "I need your password to unblock printing. I’m calling from the exams office.",
        "report",
        "End the call and contact support on a verified number. Never dictate a password.",
    ),
)
RULES = (
    (
        r"\b(urgent|immediately|within \d+ minutes?|final warning|expires? today)\b",
        "Pressure to act before checking the request.",
    ),
    (
        r"\b(password|passcode|otp|verification code|one.time code|six.digit code|2fa|pin)\b",
        "Mentions a password, PIN or second factor.",
    ),
    (
        r"\b(personal (mail|email|drive)|keep (it|this) between us|private inbox|bypass)\b",
        "Suggests moving work outside approved channels.",
    ),
    (
        r"(?i)\b(https?://|www\.|bit\.ly/|tinyurl\.com/|xn--)",
        "Contains an address. Check the destination independently.",
    ),
    (
        r"\b(enable (editing|macros)|open the attachment|download the attached)\b",
        "Asks you to open or activate a file.",
    ),
)


def assess(message):
    return [
        explanation
        for pattern, explanation in RULES
        if re.search(pattern, message, re.I)
    ]
