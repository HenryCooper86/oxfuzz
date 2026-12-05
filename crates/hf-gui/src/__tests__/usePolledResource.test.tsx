// @vitest-environment jsdom
import { act, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { usePolledResource } from "../hooks/usePolledResource";

type Seen = { data: number | null; error: string | null; loading: boolean };
let seen: Seen;
let host: HTMLDivElement;
let root: Root;

function Probe({ load }: { load: () => Promise<number> }) {
  const { data, error, loading } = usePolledResource(load);
  useEffect(() => { seen = { data, error, loading }; });
  return null;
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.useFakeTimers();
  host = document.createElement("div");
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  vi.useRealTimers();
});

const settle = () => act(async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); });

it("keeps the last good data and reports the error when a later poll fails", async () => {
  const load = vi.fn<() => Promise<number>>().mockResolvedValueOnce(7).mockRejectedValue(new Error("down"));
  await act(async () => root.render(<Probe load={load} />));
  await settle();
  expect(seen).toEqual({ data: 7, error: null, loading: false });
  await act(async () => { vi.advanceTimersByTime(5000); });
  await settle();
  expect(seen.data).toBe(7);
  expect(seen.error).toContain("down");
  expect(seen.loading).toBe(false);
});

it("does not flip loading on a background poll once data exists", async () => {
  let release!: (value: number) => void;
  const load = vi.fn<() => Promise<number>>()
    .mockResolvedValueOnce(1)
    .mockImplementationOnce(() => new Promise<number>(resolve => { release = resolve; }));
  await act(async () => root.render(<Probe load={load} />));
  await settle();
  await act(async () => { vi.advanceTimersByTime(5000); });
  expect(seen).toMatchObject({ data: 1, loading: false });
  await act(async () => release(2));
  await settle();
  expect(seen).toEqual({ data: 2, error: null, loading: false });
});
