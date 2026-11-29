import { scanFromURLAsync } from 'expo-camera';

/**
 * QR codes in an image file, read on the phone (the image never leaves it for this). Never holds anything up:
 * after `ms` it answers with none. In 0.7.8 the reader never answered for some images, and the message check
 * waited forever before sending anything.
 */
export async function codesInImage(uri: string, ms = 3000): Promise<string[]> {
  const read = scanFromURLAsync(uri, ['qr']).then((found) => found.map((c) => c.data).filter(Boolean)).catch(() => [] as string[]);
  const late = new Promise<string[]>((resolve) => setTimeout(() => resolve([]), ms));
  return Promise.race([read, late]);
}
