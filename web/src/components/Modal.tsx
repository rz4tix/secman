import { useId, useLayoutEffect, useRef, type ReactNode } from 'react';

/**
 * A dialog holding one form. The browser keeps focus inside it and Escape
 * closes it. A click outside does not, so typed input is not lost by accident.
 */
export default function Modal({ title, onClose, onSubmit, submitLabel, busy, disabled, error, children }: {
  title: string;
  onClose: () => void;
  onSubmit: () => void;
  submitLabel: string;
  busy?: boolean;
  disabled?: boolean;
  error?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleID = useId();

  useLayoutEffect(() => {
    const dialog = ref.current!;
    const opener = document.activeElement as HTMLElement | null;
    dialog.showModal();
    return () => {
      dialog.close();
      opener?.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className="modal"
      aria-labelledby={titleID}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <form
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          if (!busy && !disabled) onSubmit();
        }}
      >
        <h2 id={titleID}>{title}</h2>
        <div className="modal-form">{children}</div>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn-primary" disabled={busy || disabled}>{submitLabel}</button>
        </div>
      </form>
    </dialog>
  );
}
