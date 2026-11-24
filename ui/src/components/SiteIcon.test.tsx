import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { samplePng } from '../backend/fake-icons';
import { expectAccessible, stubBlobUrls } from '../test/helpers';
import { decodeBase64, SiteIcon } from './SiteIcon';

let blobs: ReturnType<typeof stubBlobUrls>;

beforeEach(() => {
  blobs = stubBlobUrls();
});

afterEach(() => {
  blobs.restore();
});

const image = () => document.querySelector('img');

describe('SiteIcon', () => {
  it('shows the letter avatar without an icon', () => {
    const { container } = render(<SiteIcon title="Forgejo" png={undefined} />);
    expect(container.textContent).toBe('F');
    expect(image()).toBeNull();
    expect(blobs.created).toEqual([]);
  });

  it('shows the icon through a blob: URL it creates and revokes', async () => {
    const png = samplePng('git.example.org');
    const { container, rerender, unmount } = render(
      <button type="button">
        <SiteIcon title="Forgejo" png={png} />
        Forgejo
      </button>,
    );
    const img = image() as HTMLImageElement;
    expect(img.getAttribute('src')).toBe('blob:test/1');
    expect(img.getAttribute('alt')).toBe('');
    expect(img.getAttribute('aria-hidden')).toBe('true');
    expect(container.textContent).toBe('Forgejo');
    expect(screen.getByRole('button', { name: 'Forgejo' })).toBeTruthy();
    const [blob] = blobs.created;
    expect(blob?.type).toBe('image/png');
    expect(new Uint8Array(await (blob as Blob).arrayBuffer())).toEqual(decodeBase64(png));
    await expectAccessible();

    // The same icon again keeps its URL; another icon replaces it.
    rerender(
      <button type="button">
        <SiteIcon title="Forgejo" png={png} />
        Forgejo
      </button>,
    );
    expect(blobs.created).toHaveLength(1);
    rerender(
      <button type="button">
        <SiteIcon title="Forgejo" png={samplePng('other.example.org')} />
        Forgejo
      </button>,
    );
    expect(blobs.revoked).toEqual(['blob:test/1']);
    expect(image()?.getAttribute('src')).toBe('blob:test/2');
    unmount();
    expect(blobs.live()).toEqual([]);
  });

  it('falls back to the avatar for bytes that are not base64 or not an image', () => {
    const { container, rerender } = render(<SiteIcon title="Bank" png="%%% not base64" />);
    expect(container.textContent).toBe('B');
    expect(blobs.created).toEqual([]);
    rerender(<SiteIcon title="Bank" png="AAAA" />);
    fireEvent.error(image() as HTMLImageElement);
    expect(container.textContent).toBe('B');
    expect(image()).toBeNull();
    expect(blobs.live()).toEqual([]);
  });
});
