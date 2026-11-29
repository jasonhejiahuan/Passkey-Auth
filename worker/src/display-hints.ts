export const hintsSQL = "SELECT setting_value FROM app_settings WHERE setting_key='passkey_hints'";
export const defaultHints = ["client-device", "security-key", "hybrid"];

export function validHints(value: unknown): value is string[] {
  return Array.isArray(value) && value.length <= defaultHints.length &&
    value.every(hint => defaultHints.includes(hint));
}
