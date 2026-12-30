interface PaginationProps {
  page: number;
  totalPages: number;
  total: number;
  perPage: number;
  onPageChange: (page: number) => void;
}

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

  return (
    <nav className="pagination" aria-label="Pages">
      <span className="pagination-info">{startItem}–{endItem} of {total}</span>
      <div className="pagination-pages">
        <button type="button" onClick={() => onPageChange(page - 1)} disabled={page <= 1}>‹ Prev</button>
        {pages.map((p, i) =>
          p === '...' ? (
            <span key={`gap-${i}`}>…</span>
          ) : (
            <button key={p} type="button" aria-current={p === page ? 'page' : undefined} onClick={() => onPageChange(p)}>
              {p}
            </button>
          )
        )}
        <button type="button" onClick={() => onPageChange(page + 1)} disabled={page >= totalPages}>Next ›</button>
      </div>
    </nav>
  );
}
