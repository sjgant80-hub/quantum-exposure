import * as argon2 from 'argon2';

export async function hashPassword(pw: string): Promise<string> {
  return argon2.hash(pw, { type: argon2.argon2id, memoryCost: 2 ** 16, timeCost: 3 });
}

export async function checkPassword(stored: string, pw: string): Promise<boolean> {
  try {
    return await argon2.verify(stored, pw);
  } catch {
    return false;
  }
}
