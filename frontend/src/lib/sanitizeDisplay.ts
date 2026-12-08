/**
 * Escapes invisible, bidirectional, and abnormal control characters into visible
 * placeholders (e.g. ‹U+202E›) to prevent visual spoofing in financial UIs.
 *
 * Preserves standard whitespace (\t, \n, \r) and tolerates U+FFFD replacement characters.
 */
function isDangerousCodeUnit(code: number): boolean {
  // C0 controls except \t (0x09), \n (0x0A), \r (0x0D)
  if (
    (code >= 0x0000 && code <= 0x0008) ||
    code === 0x000b ||
    code === 0x000c ||
    (code >= 0x000e && code <= 0x001f)
  ) {
    return true;
  }
  // DEL and C1 controls
  if (code >= 0x007f && code <= 0x009f) {
    return true;
  }
  // Arabic letter mark, zero-width & bidi marks, directional overrides & isolates, BOM
  if (
    code === 0x061c ||
    (code >= 0x200b && code <= 0x200f) ||
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2066 && code <= 0x2069) ||
    code === 0xfeff
  ) {
    return true;
  }
  return false;
}

function formatCodeUnitToken(code: number): string {
  return `‹U+${code.toString(16).toUpperCase().padStart(4, "0")}›`;
}

export function sanitizeDisplay(input: string | null | undefined): string {
  if (input === null || input === undefined) {
    return "";
  }

  let changed = false;
  const parts: string[] = [];

  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (isDangerousCodeUnit(code)) {
      changed = true;
      parts.push(formatCodeUnitToken(code));
    } else {
      parts.push(input[i] ?? "");
    }
  }

  return changed ? parts.join("") : input;
}
