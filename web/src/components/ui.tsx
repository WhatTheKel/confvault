import { Link } from "react-router";
import * as RDialog from "@radix-ui/react-dialog";
import { CircleNotch, X } from "@phosphor-icons/react";
import {
  forwardRef,
  useId,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

/* ---------- buttons ---------- */

type Variant = "primary" | "secondary" | "ghost" | "danger";
const variants: Record<Variant, string> = {
  primary:
    "bg-accent text-accent-fg hover:bg-accent-hover border border-transparent",
  secondary: "bg-surface text-fg border border-line-strong hover:bg-surface-2",
  ghost:
    "text-muted hover:text-fg hover:bg-surface-2 border border-transparent",
  danger:
    "bg-bad text-white dark:text-[#1a0b0d] border border-transparent hover:opacity-90",
};

export function buttonClass(variant: Variant, size: "sm" | "md", className?: string) {
  return cx(
    "inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-md font-medium",
    "transition-[background-color,color,transform] duration-150 active:translate-y-px",
    "disabled:pointer-events-none disabled:opacity-50",
    size === "sm" ? "h-7 px-2.5 text-[12.5px]" : "h-8 px-3 text-[13px]",
    variants[variant],
    className,
  );
}

/** A link that looks like a button (never a button inside a link). */
export function ButtonLink({
  to,
  variant = "secondary",
  icon,
  children,
}: {
  to: string;
  variant?: Variant;
  icon?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Link to={to} className={buttonClass(variant, "md")}>
      {icon}
      {children}
    </Link>
  );
}

export const Button = forwardRef<
  HTMLButtonElement,
  ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: Variant;
    size?: "sm" | "md";
    loading?: boolean;
    icon?: ReactNode;
  }
>(function Button(
  {
    variant = "secondary",
    size = "md",
    loading,
    icon,
    className,
    children,
    disabled,
    ...rest
  },
  ref,
) {
  return (
    <button
      ref={ref}
      disabled={disabled || loading}
      className={buttonClass(variant, size, className)}
      {...rest}
    >
      {loading ? <CircleNotch className="animate-spin" size={14} /> : icon}
      {children}
    </button>
  );
});

export function IconButton({
  label,
  children,
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return (
    <button
      aria-label={label}
      title={label}
      className={cx(
        "inline-flex size-7 items-center justify-center rounded-md text-muted transition-colors hover:bg-surface-2 hover:text-fg",
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

/* ---------- form controls ---------- */

const control =
  "rounded-md border border-line-strong bg-surface px-2.5 text-[13px] text-fg placeholder:text-faint " +
  "transition-colors hover:border-faint focus:border-accent focus:outline-none focus-visible:outline-none focus:ring-2 focus:ring-accent/25 " +
  "disabled:bg-surface-2 disabled:text-muted";

export const Input = forwardRef<
  HTMLInputElement,
  InputHTMLAttributes<HTMLInputElement>
>(function Input({ className, ...rest }, ref) {
  return (
    <input
      ref={ref}
      className={cx(control, "h-8 w-full", className)}
      {...rest}
    />
  );
});

export function Textarea({
  className,
  ...rest
}: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={cx(control, "min-h-20 w-full py-1.5 leading-5", className)}
      {...rest}
    />
  );
}

export function Select({
  className,
  children,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cx(
        control,
        "h-8 pr-7",
        !/(^|\s)w-/.test(className ?? "") && "w-full",
        className,
      )}
      {...rest}
    >
      {children}
    </select>
  );
}

/** Label above, control, then help or error below. */
export function Field({
  label,
  help,
  error,
  children,
  className,
}: {
  label: string;
  help?: ReactNode;
  error?: string | null;
  children: (id: string) => ReactNode;
  className?: string;
}) {
  const id = useId();
  return (
    <div className={cx("flex flex-col gap-1.5", className)}>
      <label htmlFor={id} className="text-[12.5px] font-medium text-fg">
        {label}
      </label>
      {children(id)}
      {error ? (
        <p className="text-[12px] text-bad">{error}</p>
      ) : help ? (
        <p className="text-[12px] leading-4 text-muted">{help}</p>
      ) : null}
    </div>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
}) {
  return (
    <label
      className={cx(
        "flex items-start gap-2.5",
        disabled ? "opacity-60" : "cursor-pointer",
      )}
    >
      <input
        type="checkbox"
        className="mt-0.5 size-3.5 accent-[var(--accent)]"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="flex flex-col">
        <span className="text-[13px] text-fg">{label}</span>
        {description && (
          <span className="text-[12px] text-muted">{description}</span>
        )}
      </span>
    </label>
  );
}

export function Switch({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className="inline-flex items-center gap-2.5 text-[13px]"
    >
      <span
        className={cx(
          "relative inline-block h-[18px] w-8 rounded-full transition-colors",
          checked ? "bg-accent" : "bg-line-strong",
        )}
      >
        <span
          className={cx(
            "absolute top-[2px] left-0 size-[14px] rounded-full bg-white shadow-sm transition-transform duration-150",
            checked ? "translate-x-[16px]" : "translate-x-[2px]",
          )}
        />
      </span>
      {label}
    </button>
  );
}

/** Segmented control for a few mutually exclusive options. */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  disabled,
}: {
  value: T;
  onChange: (v: T) => void;
  options: { value: T; label: ReactNode }[];
  disabled?: boolean;
}) {
  return (
    <div
      className="inline-flex rounded-md border border-line-strong bg-surface-2 p-0.5"
      role="radiogroup"
    >
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          disabled={disabled}
          onClick={() => onChange(o.value)}
          className={cx(
            "h-6 rounded-[5px] px-2.5 text-[12.5px] font-medium transition-colors disabled:opacity-50",
            value === o.value
              ? "bg-surface text-fg shadow-sm"
              : "text-muted hover:text-fg",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/* ---------- display ---------- */

type Tone = "ok" | "bad" | "warn" | "neutral" | "accent";
const tones: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok",
  bad: "bg-bad-soft text-bad",
  warn: "bg-warn-soft text-warn",
  neutral: "bg-surface-2 text-muted",
  accent: "bg-accent-soft text-accent",
};

export function Badge({
  tone = "neutral",
  children,
  className,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cx(
        "inline-flex h-5 items-center gap-1 whitespace-nowrap rounded-md px-1.5 text-[11.5px] font-medium",
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function Panel({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cx("rounded-lg border border-line bg-surface", className)}
    >
      {children}
    </section>
  );
}

export function PanelHeader({
  title,
  actions,
  children,
}: {
  title: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
      <div className="min-w-0">
        <h2 className="text-[13px] font-semibold">{title}</h2>
        {children}
      </div>
      {actions && <div className="flex items-center gap-1.5">{actions}</div>}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[20px] font-semibold tracking-tight">{title}</h1>
        {description && (
          <p className="mt-1 max-w-[70ch] text-muted">{description}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("skeleton rounded-md", className)} />;
}

export function EmptyState({
  icon,
  title,
  children,
  action,
}: {
  icon: ReactNode;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-start gap-3 px-6 py-12 sm:items-center sm:text-center">
      <div className="flex size-10 items-center justify-center rounded-lg border border-line bg-surface-2 text-muted">
        {icon}
      </div>
      <div>
        <p className="font-semibold">{title}</p>
        {children && <p className="mt-1 max-w-[52ch] text-muted">{children}</p>}
      </div>
      {action}
    </div>
  );
}

export function ErrorNote({
  error,
  className,
}: {
  error: unknown;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={cx(
        "rounded-md border border-bad/30 bg-bad-soft px-3 py-2 text-[12.5px] text-bad",
        className,
      )}
    >
      {error instanceof Error ? error.message : String(error)}
    </div>
  );
}

export function Mono({
  children,
  className,
  title,
}: {
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span title={title} className={cx("font-mono text-[12.5px]", className)}>{children}</span>
  );
}

/* ---------- tables ---------- */

export function Table({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx("overflow-x-auto", className)}>
      <table className="w-full border-collapse text-left">{children}</table>
    </div>
  );
}
export function Th({
  children,
  className,
}: {
  children?: ReactNode;
  className?: string;
}) {
  return (
    <th
      className={cx(
        "sticky top-0 border-b border-line bg-surface px-4 py-2 text-[12px] font-medium whitespace-nowrap text-muted",
        className,
      )}
    >
      {children}
    </th>
  );
}
export function Td({
  children,
  className,
}: {
  children?: ReactNode;
  className?: string;
}) {
  return (
    <td
      className={cx("border-b border-line px-4 py-2 align-middle", className)}
    >
      {children}
    </td>
  );
}

/* ---------- dialogs ---------- */

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  wide,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  return (
    <RDialog.Root open={open} onOpenChange={onOpenChange}>
      <RDialog.Portal>
        <RDialog.Overlay className="animate-fade fixed inset-0 z-40 bg-[rgb(10_10_20/0.45)] backdrop-blur-[2px]" />
        <RDialog.Content
          onOpenAutoFocus={(e) => {
            const field = (
              e.currentTarget as HTMLElement
            ).querySelector<HTMLElement>(
              "input:not([disabled]):not([type=checkbox]):not([type=file]), textarea, select:not([disabled])",
            );
            if (field) {
              e.preventDefault();
              field.focus();
            }
          }}
          className={cx(
            "animate-enter fixed top-[8vh] left-1/2 z-50 flex max-h-[84vh] w-[calc(100vw-2rem)] -translate-x-1/2 flex-col",
            "rounded-lg border border-line bg-surface shadow-panel focus:outline-none",
            wide ? "max-w-3xl" : "max-w-lg",
          )}
        >
          <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-3.5">
            <div>
              <RDialog.Title className="text-[15px] font-semibold">
                {title}
              </RDialog.Title>
              {description ? (
                <RDialog.Description className="mt-0.5 text-[12.5px] text-muted">
                  {description}
                </RDialog.Description>
              ) : (
                <RDialog.Description className="sr-only">
                  {String(title)}
                </RDialog.Description>
              )}
            </div>
            <RDialog.Close asChild>
              <IconButton label="Close">
                <X size={15} />
              </IconButton>
            </RDialog.Close>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
            {children}
          </div>
          {footer && (
            <div className="flex justify-end gap-2 border-t border-line px-5 py-3">
              {footer}
            </div>
          )}
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  );
}

/** Confirmation for destructive actions. */
export function Confirm({
  open,
  onOpenChange,
  title,
  children,
  confirmLabel,
  onConfirm,
  danger = true,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: string;
  children: ReactNode;
  confirmLabel: string;
  onConfirm: () => Promise<unknown>;
  danger?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setError(null);
        onOpenChange(o);
      }}
      title={title}
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button
            variant={danger ? "danger" : "primary"}
            loading={busy}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await onConfirm();
                onOpenChange(false);
              } catch (e) {
                setError(e);
              } finally {
                setBusy(false);
              }
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3 text-[13px] text-muted">
        {children}
        {error != null && <ErrorNote error={error} />}
      </div>
    </Dialog>
  );
}

/** Definition list of label/value facts. */
export function Facts({
  items,
  columns = 4,
}: {
  items: [string, ReactNode][];
  columns?: 2 | 3 | 4;
}) {
  const cols = {
    2: "sm:grid-cols-2",
    3: "sm:grid-cols-3",
    4: "sm:grid-cols-2 lg:grid-cols-4",
  }[columns];
  return (
    <dl className={cx("grid grid-cols-1 gap-x-6 gap-y-3", cols)}>
      {items.map(([k, v]) => (
        <div key={k} className="min-w-0">
          <dt className="text-[12px] text-muted">{k}</dt>
          <dd className="mt-0.5 truncate">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
