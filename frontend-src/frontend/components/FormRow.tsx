export function FormRow({ label, htmlFor, children, hint }: { label: string; htmlFor?: string; children: React.ReactNode; hint?: React.ReactNode }) {
  return (
    <div className="grid gap-1.5 px-5 py-2.5 sm:grid-cols-[240px_minmax(0,1fr)] sm:items-start sm:gap-6">
      {htmlFor ? <label htmlFor={htmlFor} className="text-sm sm:pt-2">{label}</label> : <span className="text-sm sm:pt-2">{label}</span>}
      <div className="min-w-0 max-w-xl">{children}{hint && <p className="mt-1.5 text-[13px] text-muted-foreground">{hint}</p>}</div>
    </div>
  );
}
export function FormSection({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="border-t border-border py-3 first:border-t-0"><h2 className="px-5 pb-1 text-sm font-semibold">{title}</h2>{children}</section>;
}
