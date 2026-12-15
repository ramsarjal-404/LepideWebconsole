import {
  Banner,
  Button,
  Checkbox,
  Chip,
  ConfirmDialog,
  DataTable,
  EmptyState,
  IconButton,
  Modal,
  MultiSelect,
  RadioGroup,
  SearchField,
  Segmented,
  SelectField,
  TextAreaField,
  TextField,
  ToneTag,
  focusFirstError,
  useToast,
  type Column,
} from '@lepide/ds-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { RowMenu } from '../../../shared/ui/RowMenu';
import { ProblemError, del, fileServers, list, post, put, type Policy, type Rule, type UserGroup } from './dataSourcesApi';
import { FileServerFrame, SectionIntro, usePermission } from './FileServerFrame';
import { OPERATIONS, commaList, lines, ruleErrors, ruleUsers, tipList, type RuleForm } from './fileServerRules';

const RULES = ['file-audit-rules'];
const POLICIES = ['file-audit-policies'];

/** `/settings/add-data-source/file-server/rules` (settings-add-data-source-file-server-rules.md): the Rules and Policies views, `?view=`. */
export function RulesTab() {
  const can = usePermission();
  const manage = can('core.file_auditing.manage');
  const [params, setParams] = useSearchParams();
  const view = params.get('view') === 'policies' ? 'policies' : 'rules';
  const [adding, setAdding] = useState(false);

  return (
    <FileServerFrame tab="rules">
      <SectionIntro title="Audit rules and policies" text="Rules decide which file activity a collector keeps. A policy is a set of rules, and each file server uses one policy." />
      <Banner tone="info">A rule filters events on the collector. An event a rule drops is not collected, so no Lepide product can report on it.</Banner>
      <div className="row row--between" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Segmented
          mode="tabs"
          hug
          ariaLabel="Rules or policies"
          items={[
            { value: 'rules', label: 'Rules' },
            { value: 'policies', label: 'Policies' },
          ]}
          value={view}
          onChange={(v) => setParams(v === 'policies' ? { view: 'policies' } : {}, { replace: true })}
        />
        {manage && (
          <Button variant="primary" icon="plus" onClick={() => setAdding(true)}>
            {view === 'rules' ? 'Add rule' : 'Add policy'}
          </Button>
        )}
      </div>
      {view === 'rules' ? <RulesView manage={manage} adding={adding} onAdded={() => setAdding(false)} /> : <PoliciesView manage={manage} adding={adding} onAdded={() => setAdding(false)} />}
    </FileServerFrame>
  );
}

function useLists() {
  const rules = useQuery({ queryKey: RULES, queryFn: () => list<Rule>('/api/v1/file-audit-rules'), retry: false });
  const policies = useQuery({ queryKey: POLICIES, queryFn: () => list<Policy>('/api/v1/file-audit-policies'), retry: false });
  return { rules, policies };
}

function RulesView({ manage, adding, onAdded }: { manage: boolean; adding: boolean; onAdded: () => void }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { rules, policies } = useLists();
  const [editing, setEditing] = useState<Rule | null>(null);
  const [deleting, setDeleting] = useState<Rule | null>(null);
  const reload = () => {
    void queryClient.invalidateQueries({ queryKey: RULES });
    void queryClient.invalidateQueries({ queryKey: POLICIES });
  };

  async function toggle(rule: Rule) {
    try {
      await post(`/api/v1/file-audit-rules/${rule.id}/${rule.enabled ? 'disable' : 'enable'}`);
      toast({ variant: 'success', title: `${rule.name} ${rule.enabled ? 'disabled' : 'enabled'}`, message: 'File servers apply the change within a minute.' });
    } catch {
      toast({ variant: 'error', message: 'The rule could not be changed. Try again.' });
    }

    reload();
  }

  if (rules.isError || policies.isError) {
    return <EmptyState tone="error" title="Audit rules could not be loaded" action={<Button onClick={() => void rules.refetch()}>Try again</Button>} />;
  }

  const columns: Column<Rule>[] = [
    {
      key: 'name',
      header: 'Rule name',
      value: (r) => r.name,
      render: (r) => (
        <span>
          <button type="button" className="link" onClick={() => setEditing(r)}>
            {r.name}
          </button>{' '}
          {r.builtIn && <Chip>Built-in</Chip>}
        </span>
      ),
      sortable: true,
      filterable: true,
    },
    { key: 'summary', header: 'Rule summary', value: (r) => r.summary, title: (r) => r.summary, filterable: true },
    { key: 'policy', header: 'Policy name', value: (r) => r.policy.name, sortable: true, filterable: true },
    {
      key: 'status',
      header: 'Rule status',
      value: (r) => (r.enabled ? 'Enabled' : 'Disabled'),
      render: (r) => <ToneTag tone={r.enabled ? 'good' : 'none'}>{r.enabled ? 'Enabled' : 'Disabled'}</ToneTag>,
      sortable: true,
      filterable: true,
    },
    {
      key: 'users',
      header: 'Rule users',
      value: (r) => ruleUsers(r.usersMode, r.userGroups).text,
      render: (r) => {
        const u = ruleUsers(r.usersMode, r.userGroups);
        return <span data-tip={u.tip}>{u.text}</span>;
      },
      filterable: true,
    },
  ];

  return (
    <>
      <DataTable
        columns={columns}
        rows={rules.data ?? []}
        rowKey={(r) => r.id}
        noun={['rule', 'rules']}
        defaultPageSize={10}
        loading={rules.isLoading}
        rowActions={
          manage
            ? (r) => (
                <RowMenu
                  label="Row actions"
                  items={
                    r.builtIn
                      ? [{ label: r.enabled ? 'Disable' : 'Enable', onSelect: () => void toggle(r) }]
                      : [
                          { label: 'Edit', onSelect: () => setEditing(r) },
                          { label: r.enabled ? 'Disable' : 'Enable', onSelect: () => void toggle(r) },
                          { label: 'Delete', danger: true, onSelect: () => setDeleting(r) },
                        ]
                  }
                />
              )
            : undefined
        }
      />
      {(adding || editing) && (
        <RuleDialog
          rule={editing}
          readOnly={!manage || !!editing?.builtIn}
          rules={rules.data ?? []}
          policies={policies.data ?? []}
          onClose={() => {
            setEditing(null);
            onAdded();
          }}
          onSaved={reload}
        />
      )}
      {deleting && (
        <ConfirmDialog
          open
          destructive
          title={`Delete ${deleting.name}?`}
          message={`File servers that use ${deleting.policy.name} stop applying this rule within a minute.`}
          confirmLabel="Delete rule"
          onClose={() => setDeleting(null)}
          onConfirm={() =>
            void del(`/api/v1/file-audit-rules/${deleting.id}`)
              .then(() => toast({ variant: 'success', message: `${deleting.name} deleted` }))
              .catch(() => toast({ variant: 'error', message: 'The rule could not be deleted. Try again.' }))
              .finally(() => {
                setDeleting(null);
                reload();
              })
          }
        />
      )}
    </>
  );
}

function RuleDialog({ rule, readOnly, rules, policies, onClose, onSaved }: { rule: Rule | null; readOnly: boolean; rules: Rule[]; policies: Policy[]; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const groups = useQuery({ queryKey: ['file-audit-user-groups'], queryFn: () => list<UserGroup>('/api/v1/file-audit-user-groups') });
  const choosable = policies.filter((p) => !p.builtIn || rule?.policy.id === p.id);
  const [form, setForm] = useState<RuleForm>(() => ({
    name: rule?.name ?? '',
    policyId: rule?.policy.id ?? (choosable.length === 1 ? choosable[0]!.id : ''),
    action: rule?.action ?? 'exclude',
    paths: rule?.paths.join('\n') ?? '',
    fileTypes: rule?.fileTypes.join(', ') ?? '',
    processes: rule?.processes.join(', ') ?? '',
    operations: rule?.operations ?? [],
    usersMode: rule?.usersMode ?? 'all',
    userGroupIds: rule?.userGroups.map((g) => g.id) ?? [],
    enabled: rule?.enabled ?? true,
  }));
  const [errors, setErrors] = useState<Partial<Record<keyof RuleForm, string>>>({});
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof RuleForm>(key: K, value: RuleForm[K]) => setForm((f) => ({ ...f, [key]: value }));

  async function submit() {
    if (readOnly) return onClose();
    const found = ruleErrors(
      form,
      rules.filter((r) => r.id !== rule?.id).map((r) => r.name),
    );
    setErrors(found);
    if (Object.keys(found).length > 0) return focusFirstError();
    setBusy(true);
    const body = {
      name: form.name.trim(),
      policyId: form.policyId,
      action: form.action,
      paths: lines(form.paths),
      fileTypes: commaList(form.fileTypes),
      operations: form.operations,
      processes: commaList(form.processes),
      usersMode: form.usersMode,
      userGroupIds: form.usersMode === 'selected' ? form.userGroupIds : [],
      enabled: form.enabled,
      version: rule?.version,
    };
    try {
      if (rule) {
        await put(`/api/v1/file-audit-rules/${rule.id}`, body);
        toast({ variant: 'success', message: 'Changes saved' });
      } else {
        await post('/api/v1/file-audit-rules', body);
        toast({ variant: 'success', title: 'Rule added', message: `File servers using ${policies.find((p) => p.id === form.policyId)?.name ?? 'the policy'} apply it within a minute.` });
      }

      onSaved();
      onClose();
    } catch (e) {
      const p = e instanceof ProblemError ? e.problem : null;
      if (p?.code === 'conflict.duplicate') setErrors({ name: 'A rule with this name already exists.' });
      else if (p?.errors) setErrors(Object.fromEntries(Object.entries(p.errors).map(([k, v]) => [k, v[0]])) as typeof errors);
      else toast({ variant: 'error', title: 'Not saved', message: p?.detail ?? 'Something went wrong. Try again.' });
      focusFirstError();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      icon="shield"
      title={rule ? 'Edit rule' : 'Add rule'}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{readOnly ? 'Close' : 'Cancel'}</Button>
          {!readOnly && (
            <Button variant="primary" type="submit" loading={busy}>
              {rule ? 'Save changes' : 'Add rule'}
            </Button>
          )}
        </>
      }
    >
      <fieldset disabled={readOnly} style={{ border: 0, padding: 0, margin: 0, display: 'grid', gap: 12 }}>
        <div className="fld-row">
          <TextField label="Rule name" value={form.name} maxLength={100} error={errors.name} onChange={(v) => set('name', v)} />
          <SelectField
            label="Policy"
            value={form.policyId}
            error={errors.policyId}
            disabled={choosable.length === 0}
            help={choosable.length === 0 ? 'Add a policy first, on the Policies view.' : undefined}
            options={choosable.map((p) => ({ value: p.id, label: p.name }))}
            onChange={(v) => set('policyId', v)}
          />
        </div>
        <RadioGroup
          name="rule-type"
          ariaLabel="Rule type"
          value={form.action}
          onChange={(v) => set('action', v as RuleForm['action'])}
          options={[
            { value: 'include', label: 'Include: audit only what matches' },
            { value: 'exclude', label: 'Exclude: do not audit what matches' },
          ]}
        />
        <TextAreaField
          label="Paths"
          value={form.paths}
          error={errors.paths}
          help="One per line, for example \\fs01\Finance\* or \\*\Projects\Archive\*. Leave empty for all paths."
          onChange={(v) => set('paths', v)}
        />
        <TextField label="File types" value={form.fileTypes} error={errors.fileTypes} help="Separate with commas, for example *.tmp, ~$*. Leave empty for all file types." onChange={(v) => set('fileTypes', v)} />
        <TextField
          label="Processes"
          value={form.processes}
          error={errors.processes}
          help="Program file names, separated by commas, for example backup*.exe, MsMpEng.exe. Leave empty for all programs. Use it to leave out a backup or antivirus service."
          onChange={(v) => set('processes', v)}
        />
        <MultiSelect label="Operations" selectAll placeholder="All operations" options={OPERATIONS} value={form.operations} onChange={(v) => set('operations', v)} />
        <RadioGroup
          name="rule-users"
          ariaLabel="Users"
          row
          value={form.usersMode}
          onChange={(v) => set('usersMode', v as RuleForm['usersMode'])}
          options={[
            { value: 'all', label: 'All users' },
            { value: 'selected', label: 'Selected user groups' },
          ]}
        />
        {form.usersMode === 'selected' && (
          <MultiSelect
            label="User groups"
            error={errors.userGroupIds}
            help={groups.data?.length === 0 ? 'Add a user group first, on the User groups tab.' : undefined}
            options={(groups.data ?? []).map((g) => ({ value: g.id, label: g.name }))}
            value={form.userGroupIds}
            onChange={(v) => set('userGroupIds', v)}
          />
        )}
        <Checkbox label="Enable this rule" checked={form.enabled} onChange={(v) => set('enabled', v)} />
      </fieldset>
    </Modal>
  );
}

function PoliciesView({ manage, adding, onAdded }: { manage: boolean; adding: boolean; onAdded: () => void }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { rules, policies } = useLists();
  const [search, setSearch] = useState('');
  const [editing, setEditing] = useState<Policy | null>(null);
  const [deleting, setDeleting] = useState<Policy | null>(null);
  const [nudge, setNudge] = useState<string | null>(null);
  const reload = () => {
    void queryClient.invalidateQueries({ queryKey: POLICIES });
    void queryClient.invalidateQueries({ queryKey: RULES });
    void queryClient.invalidateQueries({ queryKey: ['data-sources'] });
  };

  if (policies.isError) {
    return <EmptyState tone="error" title="Policies could not be loaded" action={<Button onClick={() => void policies.refetch()}>Try again</Button>} />;
  }

  const ruleNames = (p: Policy) => (rules.data ?? []).filter((r) => r.policy.id === p.id).map((r) => r.name);
  const q = search.trim().toLowerCase();
  const rows = (policies.data ?? []).filter((p) => !q || p.name.toLowerCase().includes(q) || (p.description ?? '').toLowerCase().includes(q));

  return (
    <>
      <DataTable
        columns={[
          {
            key: 'name',
            header: 'Policy name',
            value: (p) => p.name,
            render: (p) => (
              <span>
                <button type="button" className="link" onClick={() => setEditing(p)}>
                  {p.name}
                </button>{' '}
                {p.builtIn && <Chip>Built-in</Chip>}
              </span>
            ),
            sortable: true,
          },
          { key: 'description', header: 'Description', value: (p) => p.description ?? '', title: (p) => p.description ?? undefined, sortable: true },
          { key: 'rules', header: 'Rules', value: (p) => p.ruleCount, render: (p) => <span data-tip={tipList(ruleNames(p))}>{p.ruleCount}</span>, sortable: true },
          {
            key: 'servers',
            header: 'File servers',
            value: (p) => p.fileServers.length,
            render: (p) => <span data-tip={tipList(p.fileServers.map((f) => f.name))}>{p.fileServers.length}</span>,
            sortable: true,
          },
        ]}
        rows={rows}
        rowKey={(p) => p.id}
        noun={['policy', 'policies']}
        loading={policies.isLoading}
        toolbar={<SearchField value={search} onChange={setSearch} ariaLabel="Search policies" placeholder="Search policies" />}
        rowActions={
          manage
            ? (p) =>
                p.builtIn ? null : (
                  <>
                    <IconButton icon="edit" label={`Edit ${p.name}`} onClick={() => setEditing(p)} />
                    <IconButton icon="trash" label={`Delete ${p.name}`} onClick={() => setDeleting(p)} />
                  </>
                )
            : undefined
        }
      />
      {(adding || editing) && (
        <PolicyDialog
          policy={editing}
          readOnly={!manage || !!editing?.builtIn}
          names={(policies.data ?? []).filter((p) => p.id !== editing?.id).map((p) => p.name)}
          onClose={() => {
            setEditing(null);
            onAdded();
          }}
          onSaved={reload}
        />
      )}
      {deleting && (
        <ConfirmDialog
          open
          destructive
          title={`Delete ${deleting.name}?`}
          message={`Its ${deleting.ruleCount} rules are deleted with it.`}
          confirmLabel="Delete policy"
          onClose={() => {
            setDeleting(null);
            setNudge(null);
          }}
          onConfirm={() =>
            void del(`/api/v1/file-audit-policies/${deleting.id}`)
              .then(() => {
                toast({ variant: 'success', message: `${deleting.name} deleted` });
                setDeleting(null);
                reload();
              })
              .catch((e) =>
                e instanceof ProblemError && e.problem.code === 'conflict.policy_in_use'
                  ? setNudge('Assign its file servers to another policy first.')
                  : toast({ variant: 'error', message: 'The policy could not be deleted. Try again.' }),
              )
          }
        >
          {nudge && <p className="fld__error">{nudge}</p>}
        </ConfirmDialog>
      )}
    </>
  );
}

function PolicyDialog({ policy, readOnly, names, onClose, onSaved }: { policy: Policy | null; readOnly: boolean; names: string[]; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const servers = useQuery({ queryKey: ['data-sources', 'windows_file_server'], queryFn: fileServers });
  const [name, setName] = useState(policy?.name ?? '');
  const [description, setDescription] = useState(policy?.description ?? '');
  const [serverIds, setServerIds] = useState<string[]>(policy?.fileServers.map((f) => f.id) ?? []);
  const [errors, setErrors] = useState<{ name?: string; description?: string }>({});
  const [busy, setBusy] = useState(false);

  async function submit() {
    if (readOnly) return onClose();
    const n = name.trim();
    const found: typeof errors = {};
    if (!n || n.length > 100) found.name = 'Enter a name for the policy.';
    else if (names.some((x) => x.toLowerCase() === n.toLowerCase())) found.name = 'A policy with this name already exists.';
    if (description.length > 500) found.description = 'Enter up to 500 characters.';
    setErrors(found);
    if (Object.keys(found).length) return focusFirstError();
    setBusy(true);
    try {
      const body = { name: n, description: description || null, fileServerIds: serverIds, version: policy?.version };
      if (policy) await put(`/api/v1/file-audit-policies/${policy.id}`, body);
      else await post('/api/v1/file-audit-policies', body);
      toast({ variant: 'success', message: policy ? 'Changes saved' : 'Policy added' });
      onSaved();
      onClose();
    } catch (e) {
      if (e instanceof ProblemError && e.problem.code === 'conflict.duplicate') setErrors({ name: 'A policy with this name already exists.' });
      else toast({ variant: 'error', title: 'Not saved', message: e instanceof ProblemError ? e.message : 'Something went wrong. Try again.' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      size="sm"
      onClose={onClose}
      title={policy ? 'Edit policy' : 'Add policy'}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{readOnly ? 'Close' : 'Cancel'}</Button>
          {!readOnly && (
            <Button variant="primary" type="submit" loading={busy}>
              {policy ? 'Save changes' : 'Add policy'}
            </Button>
          )}
        </>
      }
    >
      <fieldset disabled={readOnly} style={{ border: 0, padding: 0, margin: 0, display: 'grid', gap: 12 }}>
        <TextField label="Policy name" value={name} maxLength={100} error={errors.name} onChange={setName} />
        <TextAreaField label="Description" value={description} error={errors.description} onChange={setDescription} />
        <MultiSelect
          label="File servers"
          help="A file server uses one policy. Choosing it here moves it from the policy it has now."
          options={(servers.data ?? []).map((s) => ({ value: s.id, label: `${s.fileServer.host} (${s.fileServer.policy.name})` }))}
          value={serverIds}
          onChange={setServerIds}
        />
      </fieldset>
    </Modal>
  );
}
