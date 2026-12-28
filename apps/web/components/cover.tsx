"use client";

import { useEffect, useRef, useState } from "react";
import type { Locale } from "@/lib/locales";
import { translate } from "@/lib/strings";

export type Box = [x: number, y: number, width: number, height: number];
const MAX_BYTES = 10 * 1024 * 1024;
const MAX_PIXELS = 20_000_000;
const TYPES = ["image/png", "image/jpeg", "image/webp"];

export async function open(file: File): Promise<ImageBitmap | null> {
  if (!TYPES.includes(file.type) || file.size > MAX_BYTES) return null;
  const bitmap = await createImageBitmap(file).catch(() => null);
  if (!bitmap || bitmap.width * bitmap.height > MAX_PIXELS) {
    bitmap?.close();
    return null;
  }
  return bitmap;
}

function paint(canvas: HTMLCanvasElement, bitmap: ImageBitmap, boxes: Box[]) {
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const context = canvas.getContext("2d")!;
  context.fillStyle = "#fff";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.drawImage(bitmap, 0, 0);
  context.fillStyle = "#000";
  boxes.forEach((box) => context.fillRect(...box));
  return context;
}

/** With covers, a new picture is drawn, so the hidden pixels and file metadata never leave the device. */
export async function render(file: File, bitmap: ImageBitmap, boxes: Box[]): Promise<Blob | null> {
  if (!boxes.length) return file;
  const canvas = document.createElement("canvas");
  paint(canvas, bitmap, boxes);
  const encode = (type: string) => new Promise<Blob | null>((done) => canvas.toBlob(done, type, 0.92));
  const png = file.type === "image/png" ? await encode("image/png") : null;
  const blob = png && png.size <= MAX_BYTES ? png : await encode("image/jpeg");
  return blob && blob.size <= MAX_BYTES ? blob : null;
}

type Props = { locale: Locale; bitmap: ImageBitmap; boxes: Box[]; onChange: (boxes: Box[]) => void };

export function Cover({ locale, bitmap, boxes, onChange }: Props) {
  const t = translate(locale);
  const canvas = useRef<HTMLCanvasElement>(null);
  const start = useRef<[number, number] | null>(null);
  const [box, setBox] = useState<Box | null>(null);

  useEffect(() => {
    if (!canvas.current) return;
    const context = paint(canvas.current, bitmap, boxes);
    if (box) {
      const line = Math.max(3, bitmap.width / 200);
      context.lineWidth = line * 2;
      context.strokeStyle = "#fff";
      context.strokeRect(...box);
      context.lineWidth = line;
      context.strokeStyle = "#9d1c1c";
      context.strokeRect(...box);
    }
  }, [bitmap, boxes, box]);

  const point = (event: React.PointerEvent<HTMLCanvasElement>): [number, number] => {
    const area = event.currentTarget.getBoundingClientRect();
    const clamp = (value: number, top: number) => Math.min(top, Math.max(0, value));
    return [
      clamp(((event.clientX - area.left) / area.width) * bitmap.width, bitmap.width),
      clamp(((event.clientY - area.top) / area.height) * bitmap.height, bitmap.height),
    ];
  };
  const middle = (): Box => [bitmap.width * 0.3, bitmap.height * 0.4, bitmap.width * 0.4, bitmap.height * 0.1];
  const commit = (value: Box | null) => {
    if (value && value[2] > 3 && value[3] > 3) onChange([...boxes, value]);
    setBox(null);
  };

  function key(event: React.KeyboardEvent) {
    const step = Math.max(4, bitmap.width / 50);
    const move = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] }[event.key];
    if (event.key === "Enter" && box) {
      event.preventDefault();
      commit(box);
    } else if (move) {
      event.preventDefault();
      const [x, y, width, height] = box ?? middle();
      const [dx, dy] = move as [number, number];
      const fit = (value: number, low: number, high: number) => Math.min(high, Math.max(low, value));
      setBox(event.shiftKey
        ? [x, y, fit(width + dx, step, bitmap.width - x), fit(height + dy, step, bitmap.height - y)]
        : [fit(x + dx, 0, bitmap.width - width), fit(y + dy, 0, bitmap.height - height), width, height]);
    }
  }

  return (
    <div className="mt-5">
      <h3 id="cover-title" className="font-bold">{t("cover")}</h3>
      <p id="cover-hint" className="hint">{t("coverHint")}</p>
      <canvas
        ref={canvas} tabIndex={0} role="application" aria-labelledby="cover-title" aria-describedby="cover-hint cover-count"
        className="mt-3 max-h-[28rem] max-w-full cursor-crosshair touch-pinch-zoom border border-line"
        onKeyDown={key} onBlur={() => setBox(null)}
        onPointerDown={(event) => {
          event.currentTarget.setPointerCapture(event.pointerId);
          start.current = point(event);
        }}
        onPointerMove={(event) => {
          if (!start.current) return;
          const [x, y] = point(event);
          const [a, b] = start.current;
          setBox([Math.min(a, x), Math.min(b, y), Math.abs(x - a), Math.abs(y - b)]);
        }}
        onPointerUp={() => { if (start.current) commit(box); start.current = null; }}
        onPointerCancel={() => { start.current = null; setBox(null); }}
      />
      <div className="mt-2 flex flex-wrap items-center gap-4">
        <p id="cover-count" aria-live="polite">{t("covered")}: {boxes.length}</p>
        {boxes.length > 0 && (
          <button type="button" className="quiet" onClick={() => onChange(boxes.slice(0, -1))}>{t("undo")}</button>
        )}
      </div>
    </div>
  );
}
