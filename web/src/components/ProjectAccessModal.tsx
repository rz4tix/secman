import { useState, useEffect } from 'react';
import api from '../api/client';
import { useToast } from './Toast';

interface Project {
  id: number;
  path_with_namespace: string;
}

interface Props {
  user: { id: number; username: string };
  onClose: () => void;
}

// Chooses which projects, and so which findings, one user can see.
export default function ProjectAccessModal({ user, onClose }: Props) {
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [enforced, setEnforced] = useState(true);
  const [filter, setFilter] = useState('');
  const [saving, setSaving] = useState(false);
  const { addToast } = useToast();

  useEffect(() => {
    Promise.all([api.get('/projects'), api.get(`/admin/users/${user.id}/projects`)])
      .then(([all, assigned]) => {
        setProjects(all.data.data || []);
        setSelected(new Set(assigned.data.data.project_ids));
        setEnforced(assigned.data.data.enforced);
      })
      .catch(() => {
        addToast('Failed to load project access', 'error');
        onClose();
      });
  }, [user.id]);

  const shown = (projects || []).filter((p) =>
    p.path_with_namespace.toLowerCase().includes(filter.trim().toLowerCase()));
  const allShownSelected = shown.length > 0 && shown.every((p) => selected.has(p.id));

  const setChecked = (ids: number[], checked: boolean) => {
    setSelected((previous) => {
      const next = new Set(previous);
      for (const id of ids) {
        if (checked) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  };

  const save = async () => {
    setSaving(true);
    try {
      await api.put(`/admin/users/${user.id}/projects`, { project_ids: [...selected] });
      addToast('Project access saved', 'success');
      onClose();
    } catch (err: any) {
      addToast(err?.response?.data?.error || 'Failed to save project access', 'error');
      setSaving(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h2>Projects for {user.username}</h2>
        {!enforced && (
          <p style={{ marginBottom: 16, fontSize: 14 }}>
            Every user currently sees all projects. This selection applies once the server setting
            PROJECT_ACCESS is <code>assigned</code>.
          </p>
        )}
        {projects === null ? (
          <div className="page-loading"><div className="spinner" /><p>Loading projects...</p></div>
        ) : projects.length === 0 ? (
          <p style={{ marginBottom: 20 }}>There are no projects yet. Sync projects first.</p>
        ) : (
          <div className="modal-form">
            <div className="field">
              <label htmlFor="project-filter">Filter</label>
              <input id="project-filter" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="group/project" />
            </div>
            <div className="field-checkbox" style={{ marginBottom: 8 }}>
              <label>
                <input type="checkbox" checked={allShownSelected} disabled={shown.length === 0}
                  onChange={(e) => setChecked(shown.map((p) => p.id), e.target.checked)} />
                <strong>Select all shown ({selected.size} of {projects.length} selected)</strong>
              </label>
            </div>
            <div style={{ maxHeight: '35vh', overflowY: 'auto' }}>
              {shown.map((p) => (
                <div className="field-checkbox" key={p.id} style={{ padding: '3px 0' }}>
                  <label>
                    <input type="checkbox" checked={selected.has(p.id)}
                      onChange={(e) => setChecked([p.id], e.target.checked)} />
                    {p.path_with_namespace}
                  </label>
                </div>
              ))}
              {shown.length === 0 && <p>No project matches the filter.</p>}
            </div>
          </div>
        )}
        <div className="modal-actions">
          <button className="btn-secondary" onClick={onClose}>Cancel</button>
          <button className="btn-primary" onClick={save} disabled={saving || !projects?.length}>
            {saving ? 'Saving...' : 'Save'}
          </button>
        </div>
      </div>
    </div>
  );
}
