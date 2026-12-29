interface PaginationProps {
  page: number;
  totalPages: number;
  total: number;
  perPage: number;
  onPageChange: (page: number) => void;
}

// Western color palette matching CSS design tokens
const C = {
  parchmentLight: '#f5ecda',
  parchmentDark: '#d4be8c',
  darkWood: '#4a2c17',
  woodMid: '#6b3f21',
  ink: '#2b1d0e',
  inkMuted: '#7a6a55',
  gold: '#c9a34a',
};

export default function Pagination({ page, totalPages, total, perPage, onPageChange }: PaginationProps) {
  if (totalPages <= 1) return null;

  const startItem = (page - 1) * perPage + 1;
  const endItem = Math.min(page * perPage, total);

  const pages: (number | '...')[] = [];
  const maxVisible = 7;

  if (totalPages <= maxVisible) {
    for (let i = 1; i <= totalPages; i++) pages.push(i);
  } else {
    pages.push(1);
    if (page > 3) pages.push('...');
    const start = Math.max(2, page - 1);
    const end = Math.min(totalPages - 1, page + 1);
    for (let i = start; i <= end; i++) pages.push(i);
    if (page < totalPages - 2) pages.push('...');
    pages.push(totalPages);
  }

  const container: React.CSSProperties = {
    display: 'flex',
    flexWrap: 'wrap' as const,
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '8px',
    padding: '16px 0',
    marginTop: 8,
    borderTop: '2px dashed ' + C.parchmentDark,
    fontFamily: "'IM Fell English', 'Georgia', serif",
  };

  const info: React.CSSProperties = {
    fontSize: 13,
    color: C.inkMuted,
    fontStyle: 'italic',
    whiteSpace: 'nowrap' as const,
  };

  const btn = (active: boolean, disabled: boolean): React.CSSProperties => ({
    fontFamily: "'IM Fell English', 'Georgia', serif",
    textTransform: 'uppercase',
    letterSpacing: '0.5px',
    fontWeight: 700,
    background: active ? C.darkWood : C.parchmentLight,
    border: '1px solid ' + (active ? C.darkWood : C.parchmentDark),
    borderBottom: active ? '2px solid ' + C.ink : '2px solid ' + C.woodMid,
    color: active ? C.gold : C.ink,
    padding: '6px 10px',
    fontSize: 12,
    cursor: disabled ? 'not-allowed' : 'pointer',
    transition: 'all 0.12s',
    opacity: disabled ? 0.4 : 1,
    minWidth: 32,
    textAlign: 'center' as const,
  });

  return (
    <div style={container}>
      <div style={info}>{startItem}–{endItem} of {total}</div>
      <div style={{ display: 'flex', gap: 3, alignItems: 'center', flexWrap: 'wrap' as const, justifyContent: 'center' }}>
        <button onClick={() => onPageChange(page - 1)} disabled={page <= 1} style={btn(false, page <= 1)}>
          ‹ Prev
        </button>
        {pages.map((p, i) =>
          p === '...' ? (
            <span key={`e${i}`} style={{ padding: '4px 2px', color: C.inkMuted, fontSize: 12 }}>…</span>
          ) : (
            <button key={p} onClick={() => onPageChange(p)} style={btn(p === page, false)}>
              {p}
            </button>
          )
        )}
        <button onClick={() => onPageChange(page + 1)} disabled={page >= totalPages} style={btn(false, page >= totalPages)}>
          Next ›
        </button>
      </div>
    </div>
  );
}
