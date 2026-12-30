export function ScanSkeleton() {
  return (
    <div className="space-y-8 animate-pulse" aria-busy="true" aria-label="Checking link">
      <div className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div className="h-6 w-56 bg-surface-muted rounded" />
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-6 pt-2">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div key={idx} className="space-y-2">
              <div className="h-3.5 w-20 bg-surface-muted rounded" />
              <div className="h-8 w-16 bg-surface-muted rounded" />
              <div className="h-3 w-24 bg-surface-muted rounded" />
            </div>
          ))}
        </div>
      </div>

      <div className="surface-elevated rounded-xl p-6 sm:p-8 space-y-6">
        <div className="h-5 w-48 bg-surface-muted rounded" />
        <div className="space-y-5">
          {Array.from({ length: 3 }).map((_, idx) => (
            <div key={idx} className="pl-10 space-y-2">
              <div className="h-4 w-56 bg-surface-muted rounded" />
              <div className="h-3.5 w-3/4 bg-surface-muted rounded" />
            </div>
          ))}
        </div>
      </div>

      <div className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
        <div className="h-5 w-44 bg-surface-muted rounded" />
        <div className="divide-y divide-rule">
          {Array.from({ length: 5 }).map((_, idx) => (
            <div key={idx} className="py-4 flex items-center justify-between gap-4">
              <div className="space-y-2 flex-1">
                <div className="h-4 w-2/3 bg-surface-muted rounded" />
                <div className="h-3 w-1/3 bg-surface-muted rounded" />
              </div>
              <div className="h-4 w-16 bg-surface-muted rounded shrink-0" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
