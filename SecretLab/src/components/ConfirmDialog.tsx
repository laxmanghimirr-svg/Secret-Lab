import React, { useEffect, useRef } from 'react';
import { AlertTriangle } from 'lucide-react';

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'default';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'default',
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    cancelBtnRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 no-print"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      aria-describedby="confirm-dialog-desc"
    >
      <div
        className="fixed inset-0 bg-black/70"
        onClick={() => {
          if (!busy) onCancel();
        }}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-md bg-[#13171C] border border-[#2A313A] rounded-md p-5 space-y-4">
        <div className="flex items-start gap-3">
          <div
            className={`p-2 rounded border shrink-0 ${
              variant === 'danger'
                ? 'bg-[#261417] border-[#4B2329] text-[#E06C75]'
                : 'bg-[#11221B] border-[#1F4A37] text-[#3CC28A]'
            }`}
          >
            <AlertTriangle className="w-4 h-4" />
          </div>
          <div className="space-y-1 min-w-0">
            <h2
              id="confirm-dialog-title"
              className="text-sm font-semibold text-[#E6EAEF]"
            >
              {title}
            </h2>
            <p
              id="confirm-dialog-desc"
              className="text-xs text-[#9AA4B2] leading-relaxed"
            >
              {description}
            </p>
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#232931]">
          <button
            ref={cancelBtnRef}
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="px-3.5 py-2 text-xs font-medium bg-[#0F1216] hover:bg-[#191F26] disabled:opacity-50 text-[#C8D0DA] border border-[#232931] rounded transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#22A86E]"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className={`px-3.5 py-2 text-xs font-semibold rounded transition-colors disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 ${
              variant === 'danger'
                ? 'bg-[#C94A56] hover:bg-[#D95B67] text-white focus-visible:ring-[#E06C75]'
                : 'bg-[#22A86E] hover:bg-[#2ABD7E] text-[#07110C] focus-visible:ring-[#22A86E]'
            }`}
          >
            {busy ? 'Processing...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
