import { useState, useEffect } from 'react';
import api from '../api/client';
import { errorMessage } from '../lib/format';
import { useToast } from './Toast';
import Modal from './Modal';
import { Loading } from './ui';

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
  const [error, setError] = useState('');
  const [loadFailed, setLoadFailed] = useState(false);
  const { addToast } = useToast();

  useEffect(() => {
    let current = true;
    Promise.all([api.get('/projects'), api.get(`/admin/users/${user.id}/projects`)])
      .then(([all, assigned]) => {
        if (!current) return;
        setProjects(all.data.data || []);
        setSelected(new Set(assigned.data.data.project_ids));
        setEnforced(assigned.data.data.enforced);
      })
      .catch((err) => {
        if (!current) return;
        // The list stays unknown, so Save stays off.
        setProjects([]);
        setLoadFailed(true);
        setError(errorMessage(err, 'Failed to load project access'));
      });
    return () => { current = false; };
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
    setError('');
    try {
      await api.put(`/admin/users/${user.id}/projects`, { project_ids: [...selected] });
      addToast(`Project access saved for ${user.username}`, 'success');
      onClose();
    } catch (err) {
      setError(errorMessage(err, 'Failed to save project access'));
      setSaving(false);
    }
  };

  return (
    <Modal
      title={`Projects for ${user.username}`}
      onClose={onClose}
      onSubmit={save}
      submitLabel={saving ? 'Saving...' : 'Save'}
      busy={saving}
      // An empty selection is valid: it takes all access away.
      disabled={!projects?.length}
      error={error}
    >
      {!enforced && (
        <p className="form-help">
          Every user currently sees all projects. This selection applies once the server setting
          PROJECT_ACCESS is <code>assigned</code>.
        </p>
      )}
      {projects === null ? (
        <Loading>Loading projects...</Loading>
      ) : loadFailed ? null : projects.length === 0 ? (
        <p>There are no projects yet. Sync projects first.</p>
      ) : (
        <>
          <div className="field">
            <label htmlFor="project-filter">Filter</label>
            <input
              id="project-filter"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              // Enter in the filter must not save the selection.
              onKeyDown={(e) => { if (e.key === 'Enter') e.preventDefault(); }}
              placeholder="group/project"
            />
          </div>
          <div className="field-checkbox">
            <label>
              <input
                type="checkbox"
                checked={allShownSelected}
                disabled={shown.length === 0}
                onChange={(e) => setChecked(shown.map((p) => p.id), e.target.checked)}
              />
              <strong>Select all shown ({selected.size} of {projects.length} selected)</strong>
            </label>
          </div>
          <div className="check-list">
            {shown.map((p) => (
              <div className="field-checkbox" key={p.id}>
                <label>
                  <input
                    type="checkbox"
                    checked={selected.has(p.id)}
                    onChange={(e) => setChecked([p.id], e.target.checked)}
                  />
                  {p.path_with_namespace}
                </label>
              </div>
            ))}
            {shown.length === 0 && <p>No project matches the filter.</p>}
          </div>
        </>
      )}
    </Modal>
  );
}
