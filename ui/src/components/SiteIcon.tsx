import { useCallback, useMemo, useState } from 'react';
import { Avatar } from './common';

/** The bytes of a base64 string, null if it is not valid base64. */
export function decodeBase64(text: string): Uint8Array<ArrayBuffer> | null {
  try {
    return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
  } catch {
    return null;
  }
}

/**
 * The website icon of an item (spec/19 IC-12) or, without one, the letter avatar. The PNG arrives as base64 from the
 * backend; the image is shown through a `blob:` URL created here (CSP `img-src 'self' blob:`), never a remote URL.
 * It is decoration only: hidden from screen readers, the title stays the accessible name.
 */
export function SiteIcon({ title, png }: { title: string; png: string | undefined }) {
  const bytes = useMemo(() => (png === undefined ? null : decodeBase64(png)), [png]);
  // The bytes the web view could not decode as an image; they fall back to the avatar.
  const [broken, setBroken] = useState<Uint8Array | null>(null);
  if (bytes === null || bytes === broken) {
    return <Avatar title={title} />;
  }
  return (
    <PngImage
      bytes={bytes}
      onError={() => {
        setBroken(bytes);
      }}
    />
  );
}

/** An <img> of PNG bytes; the blob: URL lives exactly as long as the element shows these bytes. */
function PngImage({ bytes, onError }: { bytes: Uint8Array<ArrayBuffer>; onError: () => void }) {
  const attach = useCallback(
    (img: HTMLImageElement) => {
      const url = URL.createObjectURL(new Blob([bytes], { type: 'image/png' }));
      img.src = url;
      return () => {
        URL.revokeObjectURL(url);
      };
    },
    [bytes],
  );
  return <img ref={attach} alt="" aria-hidden="true" onError={onError} className="size-[34px] flex-none rounded-[9px] object-contain" />;
}
