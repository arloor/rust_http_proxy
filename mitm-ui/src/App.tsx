import { managementEvents } from './events'
import { connection, downloadCa, isExtension, onConnectionChange } from './connection'
import { ConfirmDialog } from './ConfirmDialog'
import { createRefreshQueue } from './refreshQueue'
import { StubRulesDialog, headerOpLabel } from './StubRules'
import { TargetDeleteButton } from './TargetDeleteButton'
import { FormEvent, type InputHTMLAttributes, type MouseEvent as ReactMouseEvent, type RefObject, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  ApiError,
  fullUrl,
  type HostGroup,
  type RecentProxyRequest,
  type RecordDetail,
  type RecordPage,
  type RecordSummary,
  type Settings,
  type Target,
  type TlsErrorGroup,
} from './api'
import { domainSuffixes } from './domainSuffixes'
import {
  formatBytes,
  formatCaptureState,
  formatClientAddr,
  formatDuration,
  formatTime,
  parsePositiveInt,
  prettyBody,
  statusTone,
  toCurl,
  toExportText,
  toHttpResponse,
  exportFilename,
} from './format'
import { isEventStream, limitPrettyLines, parseSseFrames, summarizeSseData, SSE_PREVIEW_LINES, type SseFrame } from './sse'
import { filterUrlGroups } from './urlGroups'
import { firstNestedScrollTarget, nestedWheelDelta } from './nestedScroll'

const methods = ['', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE']
const SENSITIVE_HEADERS = new Set(['authorization', 'cookie', 'set-cookie', 'proxy-authorization'])

function App() {
  const [stubEditor, setStubEditor] = useState<{ record?: RecordDetail } | null>(null)
  const [settings, setSettings] = useState<Settings | null>(null)
  const [targets, setTargets] = useState<Target[]>([])
  const [groups, setGroups] = useState<HostGroup[]>([])
  const [tlsErrors, setTlsErrors] = useState<TlsErrorGroup[]>([])
  const [showTlsErrors, setShowTlsErrors] = useState(false)
  const [clearingTlsErrors, setClearingTlsErrors] = useState(false)
  const [records, setRecords] = useState<RecordSummary[]>([])
  const [recordsTotal, setRecordsTotal] = useState(0)
  const [nextBefore, setNextBefore] = useState<number | null>(null)
  const [selected, setSelected] = useState<RecordDetail | null>(null)
  const [host, setHost] = useState('')
  const [targetSuffixFilter, setTargetSuffixFilter] = useState('')
  const [expandedHost, setExpandedHost] = useState('')
  const [path, setPath] = useState('')
  const [method, setMethod] = useState('')
  const [status, setStatus] = useState('')
  const [clientIpInput, setClientIpInput] = useState('')
  const [clientIp, setClientIp] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [groupFilter, setGroupFilter] = useState('')
  const [sidebarWidth, setSidebarWidth] = useState(250)
  const [detailWidth, setDetailWidth] = useState(520)
  const [newTarget, setNewTarget] = useState('')
  const [error, setError] = useState('')
  const [live, setLive] = useState(false)
  const [showRecentRequests, setShowRecentRequests] = useState(false)
  const [recentRequests, setRecentRequests] = useState<RecentProxyRequest[]>([])
  const [copied, setCopied] = useState('')
  const [extensionOrigin, setExtensionOrigin] = useState(connection.origin)
  const [connectionEpoch, setConnectionEpoch] = useState(0)
  const [confirmClearOpen, setConfirmClearOpen] = useState(false)
  const [clearingRecords, setClearingRecords] = useState(false)
  const [clearError, setClearError] = useState('')
  const searchInputRef = useRef<HTMLInputElement>(null)
  const recordsRequestRef = useRef(0)
  const recentRequestRef = useRef(0)
  const metaRequestRef = useRef(0)
  const groupsRequestRef = useRef(0)
  const [historyDirty, setHistoryDirty] = useState(false)
  const selectedIdRef = useRef<string | null>(null)
  const loadedCountRef = useRef(0)
  const queryStringRef = useRef('')
  const copyTimer = useRef<number | null>(null)
  const recordsRef = useRef<RecordSummary[]>([])
  const tableWrapRef = useRef<HTMLDivElement>(null)
  const workspaceRef = useRef<HTMLElement>(null)
  const pinToLatestRef = useRef(true)
  const nextBeforeRef = useRef<number | null>(null)
  const loadingMoreRef = useRef(false)
  const [pinToLatest, setPinToLatest] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [detailLoadingId, setDetailLoadingId] = useState<string | null>(null)
  // 详情的 Request/Response tab 提到这一层：切换记录或关闭详情时 Detail 会卸载，状态不能丢
  const [detailTab, setDetailTab] = useState<'request' | 'response'>('request')
  // 详情「拉到了最下面」的状态同样跨 record 和详情关闭/重开保持
  const detailAtBottomRef = useRef(false)
  // 图片预览点开的大图（data URL），非空时显示缩放 lightbox
  const [lightboxSrc, setLightboxSrc] = useState<string | null>(null)
  const detailRequestRef = useRef(0)
  const activeRecordIdRef = useRef<string | null>(null)
  const showRecentRequestsRef = useRef(false)

  const activeRecordId = detailLoadingId ?? selected?.id ?? null
  const loadingRecord = detailLoadingId
    ? records.find((record) => record.id === detailLoadingId) ?? null
    : null
  const showDetail = detailLoadingId !== null || selected !== null

  useEffect(() => {
    selectedIdRef.current = selected?.id ?? null
  }, [selected])

  useEffect(() => {
    activeRecordIdRef.current = activeRecordId
  }, [activeRecordId])

  useEffect(() => {
    showRecentRequestsRef.current = showRecentRequests
  }, [showRecentRequests])

  useEffect(() => {
    recordsRef.current = records
    if (pinToLatestRef.current) tableWrapRef.current?.scrollTo({ top: 0 })
  }, [records])

  useEffect(() => {
    if (targetSuffixFilter && !targets.some((target) => target.suffix === targetSuffixFilter)) {
      setTargetSuffixFilter('')
    }
  }, [targets, targetSuffixFilter])

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(searchInput.trim()), 280)
    return () => window.clearTimeout(timer)
  }, [searchInput])

  useEffect(() => {
    const timer = window.setTimeout(() => setClientIp(clientIpInput.trim()), 280)
    return () => window.clearTimeout(timer)
  }, [clientIpInput])

  const queryString = useMemo(() => {
    const params = new URLSearchParams()
    if (host) params.set('host', host)
    if (path) params.set('path', path)
    if (method) params.set('method', method)
    if (status) params.set('status', status)
    if (clientIp) params.set('client_ip', clientIp)
    if (search) params.set('q', search)
    return params.toString()
  }, [host, path, method, status, clientIp, search])

  queryStringRef.current = queryString

  const handleError = useCallback((value: unknown) => {
    setError(value instanceof Error ? value.message : String(value))
  }, [])

  // 栏宽拖拽：direction=1 表示向右拖变宽（左栏），-1 表示向左拖变宽（右栏）
  // max 按工作区当前宽度动态计算，避免列宽之和超过视口
  const startColumnResize = useCallback(
    (event: ReactMouseEvent, startWidth: number, direction: 1 | -1, min: number, max: () => number, apply: (width: number) => void) => {
      event.preventDefault()
      const startX = event.clientX
      const onMove = (moveEvent: MouseEvent) => {
        apply(Math.min(max(), Math.max(min, startWidth + direction * (moveEvent.clientX - startX))))
      }
      const onUp = () => {
        document.body.classList.remove('col-resizing')
        window.removeEventListener('mousemove', onMove)
        window.removeEventListener('mouseup', onUp)
      }
      document.body.classList.add('col-resizing')
      window.addEventListener('mousemove', onMove)
      window.addEventListener('mouseup', onUp)
    },
    [],
  )

  // 窗口尺寸变化（或详情开合）时夹取列宽，优先保留侧栏合理宽度再收缩详情栏
  useEffect(() => {
    const clampColumns = () => {
      const el = workspaceRef.current
      if (!el) return
      const available = el.clientWidth - (showDetail ? 12 : 6) - (showDetail ? 360 : 470)
      if (showDetail) {
        const maxDetail = Math.max(320, Math.min(800, available - Math.min(sidebarWidth, 240)))
        const nextDetail = Math.min(detailWidth, maxDetail)
        if (nextDetail !== detailWidth) setDetailWidth(nextDetail)
        const maxSidebar = Math.max(180, Math.min(480, available - nextDetail))
        if (sidebarWidth > maxSidebar) setSidebarWidth(maxSidebar)
      } else {
        const maxSidebar = Math.max(180, Math.min(480, available))
        if (sidebarWidth > maxSidebar) setSidebarWidth(maxSidebar)
      }
    }
    clampColumns()
    window.addEventListener('resize', clampColumns)
    return () => window.removeEventListener('resize', clampColumns)
  }, [sidebarWidth, detailWidth, showDetail])

  const showCopied = useCallback((label: string) => {
    setCopied(label)
    if (copyTimer.current !== null) window.clearTimeout(copyTimer.current)
    copyTimer.current = window.setTimeout(() => setCopied(''), 1600)
  }, [])

  const copyText = useCallback(async (value: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value)
      } else {
        fallbackCopy(value)
      }
      showCopied(label)
    } catch {
      try {
        fallbackCopy(value)
        showCopied(label)
      } catch (error) {
        handleError(error)
      }
    }
  }, [handleError, showCopied])

  // 图片 body 复制的是图片本身：base64 还原为二进制写入剪贴板；
  // 剪贴板只可靠支持 PNG，其他格式先经 canvas 转成 PNG
  const copyImage = useCallback(async (dataUrl: string, label: string) => {
    try {
      const blob = await blobFromDataUrl(dataUrl)
      const png = blob.type === 'image/png' ? blob : await toPngBlob(blob)
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })])
      showCopied(label)
    } catch (error) {
      handleError(error)
    }
  }, [handleError, showCopied])

  const refreshMeta = useCallback(async () => {
    const version = ++metaRequestRef.current
    const groupVersion = ++groupsRequestRef.current
    try {
      const [nextSettings, nextTargets, nextGroups, nextTlsErrors] = await Promise.all([
        api<Settings>('/settings'),
        api<Target[]>('/targets'),
        api<HostGroup[]>('/groups'),
        api<TlsErrorGroup[]>('/tls-errors'),
      ])
      if (version !== metaRequestRef.current) return
      setSettings(nextSettings)
      setTargets(nextTargets)
      if (groupVersion === groupsRequestRef.current) setGroups(nextGroups)
      setTlsErrors(nextTlsErrors)
    } catch (value) {
      handleError(value)
    }
  }, [handleError])

  const refreshGroups = useCallback(async () => {
    try {
      const version = ++groupsRequestRef.current
      const groups = await api<HostGroup[]>('/groups')
      if (version === groupsRequestRef.current) setGroups(groups)
    } catch (value) {
      handleError(value)
    }
  }, [handleError])

  const refreshRecentRequests = useCallback(async () => {
    try {
      const version = ++recentRequestRef.current
      const requests = await api<RecentProxyRequest[]>('/recent-requests')
      if (version === recentRequestRef.current) setRecentRequests(requests)
    } catch (value) {
      handleError(value)
    }
  }, [handleError])

  const refreshDetail = useCallback(async () => {
    const id = activeRecordIdRef.current
    if (!id) return
    const version = ++detailRequestRef.current
    try {
      const detail = await api<RecordDetail>(`/records/${id}`)
      if (version !== detailRequestRef.current || activeRecordIdRef.current !== id) return
      setSelected(detail)
      setDetailLoadingId(null)
    } catch (value) {
      if (version === detailRequestRef.current) {
        setDetailLoadingId(null)
        if (value instanceof ApiError && value.status === 404) {
          activeRecordIdRef.current = null
          setSelected(null)
        } else {
          handleError(value)
        }
      }
    }
  }, [handleError])

  const refreshRecords = useCallback(async () => {
    if (!pinToLatestRef.current || loadingMoreRef.current) {
      setHistoryDirty(true)
      return
    }
    const version = ++recordsRequestRef.current
    const qs = queryStringRef.current
    try {
      const count = Math.max(loadedCountRef.current, 100)
      const records: RecordSummary[] = []
      let page: RecordPage
      let before: number | null = null
      do {
        page = await api<RecordPage>(`/records?limit=${Math.min(count - records.length, 500)}&${qs}${before === null ? '' : `&before=${before}`}`)
        if (version !== recordsRequestRef.current || qs !== queryStringRef.current) return
        if (!pinToLatestRef.current) { setHistoryDirty(true); return }
        records.push(...page.records)
        before = page.next_before
      } while (records.length < count && before !== null)
      loadedCountRef.current = records.length
      setRecords(records)
      setRecordsTotal(page.total)
      nextBeforeRef.current = before
      setNextBefore(before)
      setHistoryDirty(false)
    } catch (value) {
      if (version === recordsRequestRef.current) handleError(value)
    }
  }, [handleError])

  useEffect(() => {
    return onConnectionChange(() => {
      setExtensionOrigin(connection.origin)
      document.title = `MITM · ${connection.origin}`
      setError('')
      setConnectionEpoch((epoch) => epoch + 1)
    })
  }, [])

  useEffect(() => {
    void refreshMeta()
  }, [refreshMeta, connectionEpoch])

  // DB 大小、prune 后过期的 URL 分类计数等没有事件驱动，周期性兜底刷新
  useEffect(() => {
    const timer = window.setInterval(() => void refreshMeta(), 10_000)
    return () => window.clearInterval(timer)
  }, [refreshMeta])

  useEffect(() => {
    loadedCountRef.current = 0
    pinToLatestRef.current = true
    setPinToLatest(true)
    recordsRequestRef.current++
    loadingMoreRef.current = false
    setLoadingMore(false)
    nextBeforeRef.current = null
    setNextBefore(null)
    setRecords([])
    void refreshRecords()
  }, [queryString, refreshRecords, connectionEpoch])

  useEffect(() => {
    const source = managementEvents()
    const queue = createRefreshQueue<string>(250, async (dirty) => {
      await Promise.all([
        dirty.has('records') ? refreshRecords() : undefined,
        dirty.has('detail') ? refreshDetail() : undefined,
        dirty.has('meta') ? refreshMeta() : dirty.has('groups') ? refreshGroups() : undefined,
      ])
    })
    const recentQueue = createRefreshQueue<string>(200, async () => {
      if (showRecentRequestsRef.current) await refreshRecentRequests()
    })
    const onRecordEvent = (event: MessageEvent) => {
      if (event.type !== 'record_body_updated') queue.add('records')
      if (event.type === 'record_created') queue.add('groups')
      try {
        const data = JSON.parse(event.data) as { record_id?: string }
        if (data.record_id === activeRecordIdRef.current) queue.add('detail')
      } catch {
        queue.add('detail')
      }
    }
    const onMetaEvent = () => queue.add('meta')
    const onFullEvent = () => {
      queue.add('records', 'meta', 'detail')
      recentQueue.add('recent')
    }
    source.addEventListener('open', () => {
      setLive(true)
      setError('')
      onFullEvent()
    })
    source.addEventListener('record_created', onRecordEvent)
    source.addEventListener('record_updated', onRecordEvent)
    source.addEventListener('record_body_updated', onRecordEvent)
    source.addEventListener('settings', onMetaEvent)
    source.addEventListener('targets', onMetaEvent)
    source.addEventListener('recent_requests', () => {
      if (showRecentRequestsRef.current) recentQueue.add('recent')
    })
    source.addEventListener('tls_errors', onMetaEvent)
    source.addEventListener('records_cleared', () => {
      recordsRequestRef.current++
      loadingMoreRef.current = false
      setLoadingMore(false)
      pinToLatestRef.current = true
      setPinToLatest(true)
      loadedCountRef.current = 0
      nextBeforeRef.current = null
      setNextBefore(null)
      setRecords([])
      setRecordsTotal(0)
      detailRequestRef.current++
      activeRecordIdRef.current = null
      setSelected(null)
      setDetailLoadingId(null)
      onFullEvent()
    })
    source.addEventListener('resync', onFullEvent)
    source.onerror = () => setLive(false)
    return () => {
      source.close()
      queue.dispose()
      recentQueue.dispose()
      recordsRequestRef.current++
      detailRequestRef.current++
      recentRequestRef.current++
    }
  }, [refreshDetail, refreshGroups, refreshMeta, refreshRecentRequests, refreshRecords, connectionEpoch])

  async function updateSettings(patch: Partial<Settings>) {
    try {
      setSettings(await api<Settings>('/settings', { method: 'PATCH', body: JSON.stringify(patch) }))
      setError('')
      return true
    } catch (value) {
      handleError(value)
      return false
    }
  }

  async function createTarget(suffix: string) {
    try {
      await api<Target>('/targets', { method: 'POST', body: JSON.stringify({ suffix }) })
      await refreshMeta()
      setError('')
      return true
    } catch (value) {
      handleError(value)
      return false
    }
  }

  async function addTarget(event: FormEvent) {
    event.preventDefault()
    if (!newTarget.trim()) return
    if (await createTarget(newTarget)) setNewTarget('')
  }

  async function setTargetEnabled(target: Target, enabled: boolean) {
    try {
      await api<Target>(`/targets/${target.id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) })
      await refreshMeta()
      setError('')
    } catch (value) {
      handleError(value)
    }
  }

  function openRecentRequests() {
    showRecentRequestsRef.current = true
    setShowRecentRequests(true)
    void refreshRecentRequests()
  }

  async function selectRecord(id: string) {
    const requestId = ++detailRequestRef.current
    activeRecordIdRef.current = id
    setDetailLoadingId(id)
    try {
      const detail = await api<RecordDetail>(`/records/${id}`)
      if (requestId !== detailRequestRef.current) return
      setSelected(detail)
      setError('')
    } catch (value) {
      if (requestId !== detailRequestRef.current) return
      activeRecordIdRef.current = selectedIdRef.current
      handleError(value)
    } finally {
      if (requestId === detailRequestRef.current) setDetailLoadingId(null)
    }
  }

  const closeDetail = useCallback(() => {
    detailRequestRef.current += 1
    activeRecordIdRef.current = null
    setDetailLoadingId(null)
    setSelected(null)
  }, [])

  const loadMore = useCallback(async () => {
    const before = nextBeforeRef.current
    if (before === null || loadingMoreRef.current) return
    const version = ++recordsRequestRef.current
    const qs = queryStringRef.current
    pinToLatestRef.current = false
    setPinToLatest(false)
    loadingMoreRef.current = true
    setLoadingMore(true)
    try {
      const page = await api<RecordPage>(`/records?limit=100&${qs}&before=${before}`)
      if (version !== recordsRequestRef.current || qs !== queryStringRef.current) return
      loadedCountRef.current += page.records.length
      nextBeforeRef.current = page.next_before
      setRecords((current) => {
        const ids = new Set(current.map((record) => record.id))
        return [...current, ...page.records.filter((record) => !ids.has(record.id))]
      })
      setRecordsTotal(page.total)
      setNextBefore(page.next_before)
    } catch (value) {
      if (version === recordsRequestRef.current && qs === queryStringRef.current) handleError(value)
    } finally {
      if (version === recordsRequestRef.current) {
        loadingMoreRef.current = false
        setLoadingMore(false)
      }
    }
  }, [handleError])

  async function clearRecords() {
    setClearingRecords(true)
    setClearError('')
    try {
      await api<void>('/records', { method: 'DELETE' })
      recordsRequestRef.current++
      loadingMoreRef.current = false
      setLoadingMore(false)
      closeDetail()
      pinToLatestRef.current = true
      setPinToLatest(true)
      setHistoryDirty(false)
      loadedCountRef.current = 0
      nextBeforeRef.current = null
      setRecords([])
      setRecordsTotal(0)
      setNextBefore(null)
      setSelected(null)
      setConfirmClearOpen(false)
      await refreshMeta()
    } catch (value) {
      setClearError(value instanceof Error ? value.message : String(value))
    } finally {
      setClearingRecords(false)
    }
  }

  async function clearTlsErrors() {
    if (clearingTlsErrors) return
    setClearingTlsErrors(true)
    try {
      await api<void>('/tls-errors', { method: 'DELETE' })
      setTlsErrors([])
      setShowTlsErrors(false)
      await refreshMeta()
    } catch (value) {
      handleError(value)
    } finally {
      setClearingTlsErrors(false)
    }
  }

  function resetFilters() {
    setHost('')
    setExpandedHost('')
    setPath('')
    setMethod('')
    setStatus('')
    setClientIpInput('')
    setClientIp('')
    setSearchInput('')
    setSearch('')
    pinToLatestRef.current = true
    setPinToLatest(true)
  }

  function onTableScroll() {
    const el = tableWrapRef.current
    if (!el) return
    const nearTop = el.scrollTop <= 32
    if (nearTop !== pinToLatestRef.current) {
      pinToLatestRef.current = nearTop
      setPinToLatest(nearTop)
      if (nearTop && historyDirty) void refreshRecords()
    }
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 80
    if (nearBottom) void loadMore()
  }

  function jumpToLatest() {
    recordsRequestRef.current++
    loadingMoreRef.current = false
    setLoadingMore(false)
    loadedCountRef.current = 0
    pinToLatestRef.current = true
    setPinToLatest(true)
    tableWrapRef.current?.scrollTo({ top: 0 })
    void refreshRecords()
  }

  const moveSelection = useCallback((delta: number) => {
    const list = recordsRef.current
    if (!list.length) return
    const index = list.findIndex((record) => record.id === activeRecordIdRef.current)
    const nextIndex = Math.min(list.length - 1, Math.max(0, (index < 0 ? 0 : index) + delta))
    const next = list[nextIndex]
    if (next) {
      void selectRecord(next.id)
      const row = tableWrapRef.current?.querySelector<HTMLElement>(`tbody tr[data-record-id="${CSS.escape(next.id)}"]`)
      row?.scrollIntoView({ block: 'nearest' })
    }
  }, [])

  useEffect(() => {
    const onKey = (event: globalThis.KeyboardEvent) => {
      const target = event.target as HTMLElement
      if (target.closest('dialog, input, textarea, select, [contenteditable="true"]')) return
      if (event.key === 'Escape') {
        if (lightboxSrc) {
          setLightboxSrc(null)
          return
        }
        if (showRecentRequests) {
          setShowRecentRequests(false)
          return
        }
        closeDetail()
        return
      }
      if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault()
        searchInputRef.current?.focus()
        searchInputRef.current?.select()
        return
      }
      if (event.key === 'ArrowDown' || event.key === 'j') {
        event.preventDefault()
        moveSelection(1)
      } else if (event.key === 'ArrowUp' || event.key === 'k') {
        event.preventDefault()
        moveSelection(-1)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [closeDetail, moveSelection, lightboxSrc, showRecentRequests])

  const hasFilters = Boolean(host || path || method || status || clientIp || search)
  const tlsErrorTotal = tlsErrors.reduce((total, group) => total + group.count, 0)
  const enabledTargetsCount = targets.filter((target) => target.enabled).length
  const emptyHint = hasFilters ? '没有匹配的记录' : '等待 MITM 流量'
  const emptySub = hasFilters ? '试试放宽筛选条件' : '命中目标的 HTTPS 请求会实时出现在这里'

  // URL 分类前端搜索：粘贴完整 URL 时按 host + path 解析；host 命中保留全部 path，仅 path 命中则只展示匹配的 path
  const groupQuery = groupFilter.trim().toLowerCase()
  const filteredGroups = useMemo(
    () => filterUrlGroups(groups, groupQuery, targetSuffixFilter),
    [groups, groupQuery, targetSuffixFilter],
  )
  const groupListFiltered = Boolean(groupQuery || targetSuffixFilter)
  const showTableFooter = !pinToLatest || loadingMore

  return (
    <main>
      {error && <div className="error-banner">{error}<button onClick={() => setError('')}>×</button></div>}
      {copied && <div className="copy-toast" role="status">{copied} 已复制</div>}

      <section className="control-strip">
        <div className="control-group">
          <Toggle
            label={settings?.capture_cli_managed ? '明文抓取（启动参数）' : '明文抓取'}
            checked={settings?.capture_enabled ?? false}
            disabled={settings?.capture_cli_managed ?? false}
            title={settings?.capture_cli_managed ? '由 --mitm-dump 启动参数锁定，需修改启动命令并重启' : undefined}
            onChange={(checked) => void updateSettings({ capture_enabled: checked })}
          />
          <MaxRecordsControl
            value={settings?.max_records ?? 1000}
            onCommit={(max_records) => updateSettings({ max_records })}
          />
          <label className="number-control">Body 上限
            <select
              aria-label="Body 上限"
              value={settings?.body_limit_bytes ?? 1048576}
              onChange={(event) => void updateSettings({ body_limit_bytes: Number(event.target.value) })}
            >
              <option value={16384}>16 KiB</option><option value={65536}>64 KiB</option>
              <option value={262144}>256 KiB</option><option value={1048576}>1 MiB</option>
              <option value={4194304}>4 MiB</option><option value={10485760}>10 MiB</option>
            </select>
          </label>
        </div>
        <span className="control-divider" aria-hidden="true" />
        <div className="control-group control-actions">
          <button className="recent-requests-trigger" onClick={openRecentRequests}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>
            最近请求
          </button>
          <button className="recent-requests-trigger" onClick={() => setStubEditor({})}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m16 3 4 4-4 4"/><path d="M20 7H4"/><path d="m8 21-4-4 4-4"/><path d="M4 17h16"/></svg>
            Stub 规则
          </button>
        </div>
        <div className="status-line">
          {isExtension && (
            <span className="origin-pill" title={`扩展当前连接的服务：${extensionOrigin}`}>
              {extensionOrigin}
            </span>
          )}
          {settings?.ca_available ? (
            <a
              className="ca-pill online"
              href="/mitm/ca.crt"
              onClick={isExtension ? (event) => { event.preventDefault(); void downloadCa().catch(handleError) } : undefined}
              download="mitm-ca.crt"
              title="下载 MITM CA 证书"
            >
              <span className="dot online" />
              下载 CA
            </a>
          ) : (
            <span className="ca-pill offline" title="未配置 MITM CA">
              <span className="dot offline" />
              未配置 CA
            </span>
          )}
          {tlsErrorTotal > 0 && (
            <button
              className={`ca-alert-pill ${showTlsErrors ? 'active' : ''}`}
              title="客户端不信任 MITM CA 导致的 TLS 握手失败，点击查看分组统计"
              onClick={() => setShowTlsErrors((current) => !current)}
            >⚠ CA 未信任 {tlsErrorTotal}</button>
          )}
          <span className={`live-pill ${live ? 'on' : 'off'}`}>{live ? '● 实时' : '○ 重连中'}</span>
          <span className="stats-pill" title="数据库记录总条数 · mitm.sqlite3 主库 + WAL + SHM 总大小（每 10 秒刷新）">
            <b>{recordsTotal}</b> 条
            <i aria-hidden="true" />
            <b>{formatBytes(settings?.db_bytes ?? 0)}</b>
          </span>
          <button
            className="danger"
            disabled={recordsTotal === 0}
            title="清空数据库中的全部 MITM 明文记录，不可撤销"
            onClick={() => { setClearError(''); setConfirmClearOpen(true) }}
          >清空记录</button>
        </div>
        {showTlsErrors && tlsErrorTotal > 0 && (
          <div className="tls-error-panel">
            <div className="tls-error-head">
              <span>CA 未信任错误 · 按域名 + 客户端 IP 聚合</span>
              <div className="tls-error-actions">
                <button
                  type="button"
                  className="ghost compact"
                  disabled={clearingTlsErrors}
                  onClick={() => void clearTlsErrors()}
                >{clearingTlsErrors ? '清空中…' : '清空统计'}</button>
                <button
                  type="button"
                  className="tls-error-close"
                  aria-label="关闭"
                  onClick={() => setShowTlsErrors(false)}
                >×</button>
              </div>
            </div>
            {tlsErrors.map((group) => (
              <div className="tls-error-row" key={`${group.authority}|${group.client_ip}`}>
                <div className="tls-error-target">
                  <strong>{group.authority}</strong>
                  <span>{group.client_ip}</span>
                </div>
                <b className="tls-error-count">{group.count} 次</b>
                <span className="tls-error-time">{formatTime(group.last_seen_ms)}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      <section
        ref={workspaceRef}
        className={`workspace ${showDetail ? 'has-detail' : ''}`}
        style={{
          gridTemplateColumns: showDetail
            ? `${sidebarWidth}px 6px minmax(360px, 1fr) 6px ${detailWidth}px`
            : `${sidebarWidth}px 6px minmax(470px, 1fr)`,
        }}
      >
        <aside className="sidebar">
          <div className="panel-title">
            <span>解密域名后缀</span>
            <b title={`已启用 ${enabledTargetsCount} / 共 ${targets.length} 条`}>
              {targets.length > 0 && enabledTargetsCount < targets.length ? `${enabledTargetsCount}/${targets.length}` : targets.length}
            </b>
          </div>
          <form className="target-form" onSubmit={addTarget}>
            <ClearableInput aria-label="新目标后缀" placeholder="example.com" value={newTarget} onChange={setNewTarget} />
            <button type="submit">添加</button>
          </form>
          <div className="target-list">
            {targets.map((target) => (
              <div className={`target ${targetSuffixFilter === target.suffix ? 'active' : ''} ${target.enabled ? '' : 'off'}`} key={target.id}>
                <button
                  className="target-main"
                  aria-pressed={targetSuffixFilter === target.suffix}
                  onClick={() => {
                    setTargetSuffixFilter((current) => current === target.suffix ? '' : target.suffix)
                    setExpandedHost('')
                  }}
                  title="筛选 URL 分类，再次点击取消"
                >
                  <span>{target.suffix}</span>
                  {target.cli_managed && <em>启动参数</em>}
                </button>
                <button
                  className={`target-toggle ${target.enabled ? 'on' : ''}`}
                  role="switch"
                  aria-checked={target.enabled}
                  aria-label={`${target.enabled ? '停用' : '启用'} ${target.suffix}`}
                  title={target.enabled ? '临时关闭此目标域名后缀' : '重新启用此目标域名后缀'}
                  onClick={() => void setTargetEnabled(target, !target.enabled)}
                ><i /></button>
                {!target.cli_managed && (
                  <TargetDeleteButton suffix={target.suffix}
                    onDelete={() => api<void>(`/targets/${target.id}`, { method: 'DELETE' }).then(refreshMeta)} />
                )}
              </div>
            ))}
            {!targets.length && <p className="empty">尚未配置目标后缀</p>}
          </div>
          <div className="panel-title group-title"><span>URL 分类</span><b>{groupListFiltered ? `${filteredGroups.length}/${groups.length}` : groups.length}</b></div>
          {targetSuffixFilter && (
            <button
              type="button"
              className="suffix-filter-banner"
              title="点击取消域名后缀筛选"
              onClick={() => setTargetSuffixFilter('')}
            >
              <span>仅看后缀 <code>{targetSuffixFilter}</code></span>
              <i aria-hidden="true">×</i>
            </button>
          )}
          <ClearableInput
            aria-label="搜索 URL 分类"
            className="group-search"
            placeholder="搜索 host / path，或粘贴完整 URL…"
            value={groupFilter}
            onChange={setGroupFilter}
          />
          <button className={!host ? 'group active' : 'group'} onClick={() => { setHost(''); setExpandedHost(''); setPath('') }}>全部请求</button>
          {filteredGroups.map((group) => {
            const expanded = groupQuery ? true : expandedHost === group.host
            return (
            <div key={group.host} className="group-block">
              <button
                className={host === group.host && !path ? 'group active' : 'group'}
                aria-expanded={expanded}
                onClick={() => {
                  setHost(group.host)
                  setPath('')
                  setExpandedHost((current) => current === group.host ? '' : group.host)
                }}
              >
                <span>{group.host}</span><b>{group.count}</b>
              </button>
              {expanded && group.paths.map((item) => {
                const isActivePath = host === group.host && path === item.path
                return (
                  <button
                    key={item.path}
                    className={isActivePath ? 'path active' : 'path'}
                    onClick={() => {
                      if (isActivePath) {
                        setPath('')
                      } else {
                        setHost(group.host)
                        setExpandedHost(group.host)
                        setPath(item.path)
                      }
                    }}
                  >
                    <span>{item.path}</span><b>{item.count}</b>
                  </button>
                )
              })}
            </div>
            )
          })}
          {groupListFiltered && !filteredGroups.length && <p className="empty">没有匹配的分类</p>}
        </aside>

        <div
          className="col-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label="调整侧栏宽度"
          onMouseDown={(event) => startColumnResize(event, sidebarWidth, 1, 180, () => {
            const w = workspaceRef.current?.clientWidth ?? window.innerWidth
            return Math.max(180, Math.min(480, w - (showDetail ? 360 + 12 + detailWidth : 470 + 6)))
          }, setSidebarWidth)}
        />

        <section className="records-panel">
          <div className="filters">
            <ClearableInput inputRef={searchInputRef} aria-label="搜索 URL" placeholder="搜索 URL…（按 / 聚焦）" value={searchInput} onChange={setSearchInput} />
            <ClearableInput aria-label="客户端 IP" className="client-ip-input" placeholder="客户端 IP" value={clientIpInput} onChange={setClientIpInput} />
            <select aria-label="请求方法" value={method} onChange={(e) => setMethod(e.target.value)}>{methods.map((item) => <option key={item} value={item}>{item || '全部方法'}</option>)}</select>
            <ClearableInput aria-label="状态码" className="status-input" placeholder="状态码" value={status} onChange={(value) => setStatus(value.replace(/\D/g, '').slice(0, 3))} />
          </div>
          {hasFilters && (
            <div className="filter-chips">
              {host && <button onClick={() => { setHost(''); setExpandedHost(''); setPath('') }}>host: {host} ×</button>}
              {path && <button onClick={() => setPath('')}>path: {path} ×</button>}
              {method && <button onClick={() => setMethod('')}>{method} ×</button>}
              {status && <button onClick={() => setStatus('')}>状态 {status} ×</button>}
              {clientIp && <button onClick={() => { setClientIpInput(''); setClientIp('') }}>客户端 {clientIp} ×</button>}
              {search && <button onClick={() => { setSearchInput(''); setSearch('') }}>搜索 “{search}” ×</button>}
              <button className="reset" onClick={resetFilters}>清除筛选</button>
            </div>
          )}
          <div className="table-wrap" ref={tableWrapRef} onScroll={onTableScroll}>
            <table>
              <thead><tr><th>时间</th><th>客户端</th><th>方法</th><th>URL</th><th>状态</th><th>耗时</th><th>抓取</th></tr></thead>
              <tbody>
                {records.map((record) => (
                  <tr
                    key={record.id}
                    data-record-id={record.id}
                    className={activeRecordId === record.id ? 'selected' : ''}
                    onClick={() => {
                      if (activeRecordId === record.id) closeDetail()
                      else void selectRecord(record.id)
                    }}
                  >
                    <td className="mono muted">{formatTime(record.started_at_ms)}</td>
                    <td
                      className="client-cell"
                      onClick={(event) => {
                        event.stopPropagation()
                        void copyText(record.client_ip, 'IP')
                      }}
                    >
                      <button
                        className="client-addr"
                        title="复制客户端 IP"
                        onClick={(event) => {
                          event.stopPropagation()
                          void copyText(record.client_ip, 'IP')
                        }}
                      >{formatClientAddr(record.client_ip, record.client_port)}</button>
                    </td>
                    <td><span className={`method method-${record.method.toLowerCase()}`}>{record.method}</span></td>
                    <td className="url-cell" title={fullUrl(record)}><strong>{record.host}</strong><span>{record.path}{record.query ? `?${record.query}` : ''}</span></td>
                    <td><span className={`status-badge status-${statusTone(record.status)}`}>{record.status ?? '…'}</span></td>
                    <td className="mono muted">{formatDuration(record.duration_ms)}</td>
                    <td><span className={`state state-${record.capture_state}`}>{formatCaptureState(record.capture_state)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!records.length && <div className="empty-table"><span>◎</span><p>{emptyHint}</p><small>{emptySub}</small></div>}
          </div>
          {showTableFooter && (
            <div className="table-footer">
              {!pinToLatest && <button className={`jump-latest ${historyDirty ? 'dirty' : ''}`} onClick={jumpToLatest}>{historyDirty ? '● 请求有更新，回到最新' : '↑ 回到最新'}</button>}
              {loadingMore && <span className="loading-more">正在加载更早记录…</span>}
              {!loadingMore && nextBefore === null && records.length > 0 && !pinToLatest && (
                <span className="loading-more">已到最早记录</span>
              )}
            </div>
          )}
        </section>

        {showDetail && (
          <div
            className="col-resizer"
            role="separator"
            aria-orientation="vertical"
            aria-label="调整详情宽度"
            onMouseDown={(event) => startColumnResize(event, detailWidth, -1, 320, () => {
              const w = workspaceRef.current?.clientWidth ?? window.innerWidth
              return Math.max(320, Math.min(800, w - 360 - 12 - sidebarWidth))
            }, setDetailWidth)}
          />
        )}
        {detailLoadingId
          ? <DetailLoading record={loadingRecord} tab={detailTab} onTabChange={setDetailTab} onClose={closeDetail} />
          : selected && (
            <Detail
              detail={selected}
              onCreateStub={() => setStubEditor({ record: selected })}
              tab={detailTab}
              onTabChange={setDetailTab}
              onClose={closeDetail}
              onCopy={copyText}
              onCopyImage={copyImage}
              atBottomRef={detailAtBottomRef}
              onZoomImage={setLightboxSrc}
            />
          )}
      </section>
      {showRecentRequests && (
        <RecentRequestsModal
          requests={recentRequests}
          targets={targets}
          onAdd={createTarget}
          onClose={() => setShowRecentRequests(false)}
          onRefresh={() => void refreshRecentRequests()}
        />
      )}
      {stubEditor && <StubRulesDialog record={stubEditor.record} onClose={() => setStubEditor(null)} />}
      {lightboxSrc && <ImageLightbox src={lightboxSrc} onClose={() => setLightboxSrc(null)} />}
      <ConfirmDialog
        open={confirmClearOpen}
        title="清空所有 MITM 明文记录？"
        confirmLabel={clearingRecords ? '清空中…' : '确认清空'}
        cancelLabel="取消"
        busy={clearingRecords}
        error={clearError}
        onConfirm={clearRecords}
        onCancel={() => setConfirmClearOpen(false)}
      >
        <p>将删除数据库中的全部 <strong>{recordsTotal}</strong> 条明文抓取记录，此操作不可撤销。已配置的解密域名后缀与 Stub 规则会保留。</p>
      </ConfirmDialog>
    </main>
  )
}

function RecentRequestsModal({
  requests,
  targets,
  onAdd,
  onClose,
  onRefresh,
}: {
  requests: RecentProxyRequest[]
  targets: Target[]
  onAdd: (suffix: string) => Promise<boolean>
  onClose: () => void
  onRefresh: () => void
}) {
  const [selections, setSelections] = useState<Record<number, string>>({})
  const [addingId, setAddingId] = useState<number | null>(null)
  const [filter, setFilter] = useState('')
  const existing = useMemo(() => new Set(targets.map((target) => target.suffix)), [targets])
  const query = filter.trim().toLowerCase()
  const filteredRequests = useMemo(() => {
    if (!query) return requests
    return requests.filter((request) =>
      request.host.toLowerCase().includes(query)
      || request.url.toLowerCase().includes(query)
      || request.client_ip.toLowerCase().includes(query)
      || request.method.toLowerCase().includes(query),
    )
  }, [requests, query])

  async function add(request: RecentProxyRequest, suffix: string) {
    setAddingId(request.id)
    try {
      await onAdd(suffix)
    } finally {
      setAddingId(null)
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={(event) => {
      if (event.target === event.currentTarget) onClose()
    }}>
      <section className="recent-modal" role="dialog" aria-modal="true" aria-labelledby="recent-requests-title">
        <header className="recent-modal-head">
          <div>
            <h2 id="recent-requests-title">最近代理请求</h2>
            <p>
              {query
                ? `匹配 ${filteredRequests.length} / 共 ${requests.length} 条代理请求`
                : `显示本应用进程内最近 ${requests.length} 条代理请求，可选择域名后缀级别后加入目标。`}
            </p>
          </div>
          <div className="recent-modal-actions">
            <ClearableInput
              aria-label="筛选最近代理请求"
              className="recent-filter-input"
              placeholder="筛选域名 / URL / IP…"
              value={filter}
              onChange={setFilter}
            />
            <button className="ghost" onClick={onRefresh}>刷新</button>
            <button className="modal-close" aria-label="关闭最近请求" onClick={onClose}>×</button>
          </div>
        </header>
        <div className="recent-list">
          {filteredRequests.map((request) => {
            const suffixes = domainSuffixes(request.host)
            const selectedSuffix = selections[request.id] ?? suffixes[0] ?? ''
            const alreadyAdded = existing.has(selectedSuffix)
            return (
              <article className="recent-request" key={request.id}>
                <div className="recent-request-meta">
                  <span className={`method method-${request.method.toLowerCase()}`}>{request.method}</span>
                  <time>{formatTime(request.started_at_ms)}</time>
                  <span>{request.client_ip}</span>
                </div>
                <div className="recent-request-url" title={request.url}>{request.url}</div>
                <div className="recent-suffix-action">
                  <label>
                    <span>目标域名后缀</span>
                    <select
                      aria-label={`${request.host} 的目标域名后缀级别`}
                      value={selectedSuffix}
                      onChange={(event) => setSelections((current) => ({
                        ...current,
                        [request.id]: event.target.value,
                      }))}
                    >
                      {suffixes.map((suffix, index) => (
                        <option key={suffix} value={suffix}>
                          {suffix}{index === 0 ? '（精确主机）' : ''}
                        </option>
                      ))}
                    </select>
                  </label>
                  <button
                    className="add-recent-target"
                    disabled={!selectedSuffix || alreadyAdded || addingId === request.id}
                    onClick={() => void add(request, selectedSuffix)}
                  >
                    {addingId === request.id ? '添加中…' : alreadyAdded ? '已添加' : '加入目标'}
                  </button>
                </div>
              </article>
            )
          })}
          {!filteredRequests.length && (
            <div className="recent-empty">
              <span>◎</span>
              <p>{query ? '没有匹配的代理请求' : '还没有代理请求'}</p>
              <small>{query ? '试试更换关键词或清空筛选条件。' : '通过本代理访问 HTTP 或 HTTPS 地址后，请求会出现在这里。'}</small>
            </div>
          )}
        </div>
      </section>
    </div>
  )
}

function downloadText(filename: string, content: string) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const objectUrl = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = objectUrl
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(objectUrl)
}

function fallbackCopy(value: string) {
  const area = document.createElement('textarea')
  area.value = value
  area.setAttribute('readonly', '')
  area.style.position = 'fixed'
  area.style.left = '-9999px'
  document.body.appendChild(area)
  area.select()
  const ok = document.execCommand('copy')
  document.body.removeChild(area)
  if (!ok) throw new Error('复制失败，请手动选择文本')
}

async function blobFromDataUrl(dataUrl: string): Promise<Blob> {
  const [head, data] = dataUrl.split(',')
  const mime = /data:(.*?);base64/.exec(head)?.[1] ?? 'application/octet-stream'
  const binary = atob(data)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index)
  return new Blob([bytes], { type: mime })
}

async function toPngBlob(blob: Blob): Promise<Blob> {
  const bitmap = await createImageBitmap(blob)
  const canvas = document.createElement('canvas')
  canvas.width = bitmap.width
  canvas.height = bitmap.height
  canvas.getContext('2d')?.drawImage(bitmap, 0, 0)
  bitmap.close()
  return new Promise((resolve, reject) =>
    canvas.toBlob((png) => (png ? resolve(png) : reject(new Error('图片转换为 PNG 失败'))), 'image/png'),
  )
}

function ClearableInput({
  value,
  onChange,
  className,
  inputRef,
  ...props
}: {
  value: string
  onChange: (value: string) => void
  inputRef?: RefObject<HTMLInputElement | null>
} & Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange' | 'className'> & { className?: string }) {
  return (
    <span className={className ? `clearable ${className}` : 'clearable'}>
      <input ref={inputRef} {...props} value={value} onChange={(event) => onChange(event.target.value)} />
      {value && (
        <button type="button" className="input-clear" aria-label="清空" tabIndex={-1} onClick={() => onChange('')}>×</button>
      )}
    </span>
  )
}

function MaxRecordsControl({
  value,
  onCommit,
}: {
  value: number
  onCommit: (next: number) => Promise<boolean>
}) {
  const [draft, setDraft] = useState(String(value))
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const savedTimer = useRef<number | null>(null)

  useEffect(() => {
    if (!dirty && !saving) setDraft(String(value))
  }, [value, dirty, saving])

  async function commit(raw = draft) {
    const parsed = parsePositiveInt(raw)
    if (parsed === null) {
      setDraft(String(value))
      setDirty(false)
      return
    }
    setDraft(String(parsed))
    if (parsed === value) {
      setDirty(false)
      return
    }
    setSaving(true)
    const ok = await onCommit(parsed)
    setSaving(false)
    if (!ok) {
      setDirty(true)
      return
    }
    setDirty(false)
    setSaved(true)
    if (savedTimer.current !== null) window.clearTimeout(savedTimer.current)
    savedTimer.current = window.setTimeout(() => setSaved(false), 1600)
  }

  return (
    <label className={`number-control${dirty ? ' dirty' : ''}`} title="点击「应用」后生效；降低条数会删除旧记录并在后台压缩数据库">
      留存记录
      <input
        aria-label="留存记录"
        type="number"
        min="1"
        step="1"
        disabled={saving}
        value={draft}
        onChange={(event) => {
          setDraft(event.target.value)
          setDirty(event.target.value !== String(value))
          setSaved(false)
        }}
        onKeyDown={(event) => {
          if (event.key === 'Enter') {
            event.preventDefault()
            void commit()
          } else if (event.key === 'Escape') {
            setDraft(String(value))
            setDirty(false)
            event.currentTarget.blur()
          }
        }}
      />
      {dirty && (
        <button type="button" className="apply-setting" disabled={saving} onClick={() => void commit()}>
          {saving ? '保存中' : '应用'}
        </button>
      )}
      {saved && !dirty && <span className="setting-saved">已保存</span>}
    </label>
  )
}

function Toggle({ label, checked, disabled, title, onChange }: { label: string; checked: boolean; disabled?: boolean; title?: string; onChange: (value: boolean) => void }) {
  return <label className={`toggle-control ${disabled ? 'disabled' : ''}`} title={title}><span>{label}</span>
    <input type="checkbox" checked={checked} disabled={disabled} onChange={(event) => onChange(event.target.checked)} />
    <i aria-hidden="true" />
  </label>
}

function DetailLoading({
  record,
  tab,
  onTabChange,
  onClose,
}: {
  record: RecordSummary | null
  tab: 'request' | 'response'
  onTabChange: (tab: 'request' | 'response') => void
  onClose: () => void
}) {
  return (
    <aside className="detail detail-loading" aria-busy="true" aria-live="polite">
      <div className="detail-head">
        <div>
          {record && <span className={`method method-${record.method.toLowerCase()}`}>{record.method}</span>}
          {record && <span className={`status-badge status-${statusTone(record.status)}`}>{record.status ?? '…'}</span>}
        </div>
        <button aria-label="关闭详情" onClick={onClose}>×</button>
      </div>
      {record && <p className="detail-url loading-detail-url">{fullUrl(record)}</p>}
      <div className="tabs">
        <button className={tab === 'request' ? 'active' : ''} onClick={() => onTabChange('request')}>Request</button>
        <button className={tab === 'response' ? 'active' : ''} onClick={() => onTabChange('response')}>Response</button>
      </div>
      <div className="detail-loading-message">
        <span className="loading-spinner" aria-hidden="true" />
        <span><strong>正在加载详情</strong><small>正在读取 Headers 和 Body…</small></span>
      </div>
      <div className="skeleton-section" aria-hidden="true">
        <span className="skeleton-heading" />
        <span className="skeleton-line" />
        <span className="skeleton-line short" />
        <span className="skeleton-line" />
      </div>
      <div className="skeleton-section body-skeleton" aria-hidden="true">
        <span className="skeleton-heading" />
        <span className="skeleton-line" />
        <span className="skeleton-line medium" />
        <span className="skeleton-line short" />
        <span className="skeleton-line medium" />
      </div>
    </aside>
  )
}

function Detail({
  detail,
  onCreateStub,
  tab,
  onTabChange,
  onClose,
  onCopy,
  onCopyImage,
  atBottomRef,
  onZoomImage,
}: {
  detail: RecordDetail
  onCreateStub: () => void
  tab: 'request' | 'response'
  onTabChange: (tab: 'request' | 'response') => void
  onClose: () => void
  onCopy: (value: string, label: string) => void
  onCopyImage: (dataUrl: string, label: string) => void
  atBottomRef: { current: boolean }
  onZoomImage: (dataUrl: string) => void
}) {
  const [pretty, setPretty] = useState(true)
  const [wrapBody, setWrapBody] = useState(true)
  const [headersCollapsed, setHeadersCollapsed] = useState(false)
  const [headerFilter, setHeaderFilter] = useState('')
  const asideRef = useRef<HTMLElement>(null)
  const scrollToBottomIfPinned = useCallback(() => {
    const el = asideRef.current
    if (el && atBottomRef.current) el.scrollTop = el.scrollHeight
  }, [atBottomRef])
  // 切换 record 后，如果之前处于「拉到了最下面」状态，新记录也保持吸底
  useEffect(() => scrollToBottomIfPinned(), [detail.id, scrollToBottomIfPinned])
  const onDetailScroll = () => {
    const el = asideRef.current
    if (el) atBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 8
  }
  const request = tab === 'request'
  const edits = (request ? detail.stub?.request_headers : detail.stub?.response_headers) ?? []
  const headers = request ? detail.request_headers : detail.response_headers
  const normalizedHeaderQuery = headerFilter.trim().toLowerCase()
  const visibleHeaders = useMemo(() => {
    const indexed = headers.map((pair, index) => ({ pair, index }))
    if (!normalizedHeaderQuery) return indexed
    return indexed.filter(({ pair: [name, value] }) =>
      name.toLowerCase().includes(normalizedHeaderQuery) || value.toLowerCase().includes(normalizedHeaderQuery),
    )
  }, [headers, normalizedHeaderQuery])
  const rawBody = request ? detail.request_body : detail.response_body
  const body = pretty ? prettyBody(rawBody) : rawBody
  const note = request ? detail.request_body_note : detail.response_body_note
  const bytes = request ? detail.request_body_bytes : detail.response_body_bytes
  const truncated = request ? detail.request_body_truncated : detail.response_body_truncated
  const imageMediaType = request ? detail.request_body_image : detail.response_body_image
  const eventStream = !request && isEventStream(headers, rawBody)
  // 后端只对完整（未截断）的图片 body 落 base64，此时可直接预览
  const imagePreview = imageMediaType && rawBody && !truncated ? `data:${imageMediaType};base64,${rawBody}` : null
  const url = fullUrl(detail)
  return (
    <aside className="detail" ref={asideRef} onScroll={onDetailScroll}>
      <div className="detail-sticky-top">
        <div className="detail-head">
          <div>
            <span className={`method method-${detail.method.toLowerCase()}`}>{detail.method}</span>
            <b className={`status-badge status-${statusTone(detail.status)}`}>{detail.status ?? 'PENDING'}</b>
            <span className={`state state-${detail.capture_state}`}>{formatCaptureState(detail.capture_state)}</span>
          </div>
          <button aria-label="关闭详情" title="关闭详情 (Esc)" onClick={onClose}>×</button>
        </div>
        <div className="tabs">
          <button className={tab === 'request' ? 'active' : ''} onClick={() => onTabChange('request')}>
            Request
            <span className="tab-meta">{detail.request_headers.length}{detail.request_body_bytes > 0 ? ` · ${formatBytes(detail.request_body_bytes)}` : ''}</span>
          </button>
          <button className={tab === 'response' ? 'active' : ''} onClick={() => onTabChange('response')}>
            Response
            <span className="tab-meta">{detail.response_headers.length}{detail.response_body_bytes > 0 ? ` · ${formatBytes(detail.response_body_bytes)}` : ''}</span>
          </button>
        </div>
      </div>

      <div className="detail-url-box">
        <p className="detail-url">{url}</p>
        <div className="detail-meta">
          <span>{formatClientAddr(detail.client_ip, detail.client_port)}</span>
          {detail.proxy_username && <span>{detail.proxy_username}</span>}
          <span>{formatDuration(detail.duration_ms)}</span>
          {detail.request_version && <span>{detail.request_version}{detail.response_version ? ` → ${detail.response_version}` : ''}</span>}
        </div>
      </div>

      <div className="detail-actions">
        <button className="detail-stub-btn" title="为此请求创建或打开 Stub 规则" onClick={onCreateStub}>✦ 创建 Stub</button>
        <button className="ghost" onClick={() => void onCopy(url, 'URL')}>复制 URL</button>
        <button className="ghost" onClick={() => void onCopy(toCurl(detail), 'cURL')}>复制 cURL</button>
        <button className="ghost" onClick={() => void onCopy(toHttpResponse(detail), '响应')}>复制响应</button>
        <button className="ghost" onClick={() => downloadText(exportFilename(detail), toExportText(detail))}>导出文本</button>
      </div>

      {detail.stub && <div className="stub-origin-note"><b>mitm-stub · {detail.stub.source === 'file' ? ((detail.stub.rule_ids?.length ?? 0) > 1 ? '配置文件 + UI 规则' : '配置文件') : 'UI 规则'}{(detail.stub.rule_ids?.length ?? 0) > 1 ? ` · ${detail.stub.rule_ids!.length} 条规则累积` : ''}</b><span>{request
        ? `${detail.stub.mode === 'upstream' ? '请求转发至替代上游；' : detail.stub.mode === 'response' ? '直接返回配置响应，未发送到上游；' : ''}${edits.length ? '下方标记的请求头由规则修改。' : '请求内容来自客户端。'}`
        : detail.stub.mode === 'response' ? 'Body 与状态码来自 Stub 覆写。' : detail.stub.mode === 'upstream' ? 'Body 与状态码来自 Stub 上游。' : 'Body 与状态码来自原始服务。'}{!request && edits.length > 0 ? ' 标记的响应头由规则修改。' : ''}</span>{!request && !!detail.stub.response_body_edits?.length && <small>配置了 {detail.stub.response_body_edits.length} 个正文操作；执行结果见正文提示。</small>}{detail.stub.upstream && <code>{detail.stub.upstream}</code>}{edits.length > 0 && <div className="stub-applied-headers">{edits.map((edit, i) => <span key={i}>{headerOpLabel[edit.op]} {edit.name}{edit.note && <small title={edit.note}> · {edit.note}</small>}</span>)}</div>}</div>}

      <div className="detail-section-head">
        <button type="button" className="section-toggle" aria-expanded={!headersCollapsed} onClick={() => setHeadersCollapsed((v) => !v)}>
          <i aria-hidden="true">{headersCollapsed ? '▸' : '▾'}</i>
          Headers
          <small>{normalizedHeaderQuery ? `${visibleHeaders.length}/${headers.length}` : headers.length}</small>
        </button>
        <span className="heading-actions">
          {!headersCollapsed && (headers.length >= 6 || headerFilter) && (
            <ClearableInput
              aria-label="筛选 Headers"
              className="header-filter-input"
              placeholder="筛选 Header…"
              value={headerFilter}
              onChange={setHeaderFilter}
            />
          )}
          <button className="ghost compact" disabled={headers.length === 0} onClick={() => void onCopy(headers.map(([name, value]) => `${name}: ${value}`).join('\n'), 'Headers')}>复制</button>
        </span>
      </div>
      {!headersCollapsed && (
        <div className="header-list">
          {headers.length === 0 && <div className="empty-headers">(none)</div>}
          {headers.length > 0 && visibleHeaders.length === 0 && <div className="empty-headers">没有匹配的 Header</div>}
          {visibleHeaders.map(({ pair: [name, value], index }) => {
            const headerEdits = edits.filter((edit) => edit.name.toLowerCase() === name.toLowerCase())
            // An append keeps the upstream values; only the final appended rows belong to the rule.
            const fromStub = (!request && detail.stub?.mode === 'response') || headerEdits.some((edit) => edit.op === 'set') ||
              (headerEdits.some((edit) => edit.op === 'remove') && headerEdits.some((edit) => edit.op === 'add')) ||
              headers.slice(index).filter(([other]) => other.toLowerCase() === name.toLowerCase()).length <= headerEdits.filter((edit) => edit.op === 'add').length
            return <div className={`header-row ${SENSITIVE_HEADERS.has(name.toLowerCase()) ? 'sensitive' : ''}`} key={`${name}-${index}`}>
              <span className="header-name">{name}{fromStub && <i className="stub-badge" title="此 Header 由 mitm-stub 规则修改">stub</i>}</span>
              <span className="header-value">{value}</span>
              <button
                className="ghost compact header-copy"
                aria-label={`复制 ${name}`}
                title="复制（key 和 value 以换行分隔）"
                onClick={() => void onCopy(`${name}\n${value}`, name)}
              >复制</button>
            </div>
          })}
        </div>
      )}

      <div className="detail-section-head">
        <h3>Body</h3>
        <span className="heading-actions">
          <small>{formatBytes(bytes)}{truncated ? ' · 已截断' : ''}{imageMediaType ? ` · ${imageMediaType}` : ''}</small>
          {!imagePreview && !(eventStream && pretty) && (
            <label className="pretty-toggle">
              <input type="checkbox" checked={wrapBody} onChange={(event) => setWrapBody(event.target.checked)} />
              换行
            </label>
          )}
          {!imagePreview && (
            <label className="pretty-toggle">
              <input type="checkbox" checked={pretty} onChange={(event) => setPretty(event.target.checked)} />
              {eventStream ? '事件视图' : '格式化'}
            </label>
          )}
          {imagePreview
            ? <button className="ghost compact" onClick={() => void onCopyImage(imagePreview, '图片')}>复制图片</button>
            : <button className="ghost compact" disabled={!rawBody} onClick={() => void onCopy(body || rawBody, 'Body')}>复制</button>}
        </span>
      </div>
      {note && <div className="note">{note}</div>}
      {imagePreview
        ? (
          <img
            className="body-image-preview"
            src={imagePreview}
            alt={`${imageMediaType} 预览`}
            title="点击查看大图"
            onClick={() => onZoomImage(imagePreview)}
            onLoad={scrollToBottomIfPinned}
          />
        )
        : eventStream && pretty
          ? <SseBody key={detail.id} body={rawBody} onCopy={onCopy} />
          : <pre className={`body-content ${wrapBody ? '' : 'nowrap'}`}>{body || '(empty)'}</pre>}
      {detail.error && <div className="note error-note">{detail.error}</div>}
    </aside>
  )
}

function SseBody({ body, onCopy }: { body: string; onCopy: (value: string, label: string) => void }) {
  const frames = parseSseFrames(body)
  const containerRef = useRef<HTMLDivElement>(null)
  const pinnedRef = useRef(true)
  const jumpingRef = useRef(false)
  const seenRef = useRef(frames.length)
  const [atLatest, setAtLatest] = useState(true)
  const [unseen, setUnseen] = useState(0)
  useEffect(() => {
    const el = containerRef.current
    if (el && pinnedRef.current) {
      el.scrollTop = el.scrollHeight
      seenRef.current = frames.length
      setAtLatest(true)
      setUnseen(0)
    } else {
      setUnseen(Math.max(0, frames.length - seenRef.current))
    }
  }, [body, frames.length])
  const onScroll = () => {
    const el = containerRef.current
    if (!el) return
    const latest = el.scrollHeight - el.scrollTop - el.clientHeight <= 8
    if (latest) {
      jumpingRef.current = false
      pinnedRef.current = true
      seenRef.current = frames.length
      setUnseen(0)
      setAtLatest(true)
    } else if (!jumpingRef.current) {
      // 平滑跳转途中的中间位置不算用户主动离开底部
      if (pinnedRef.current) seenRef.current = frames.length
      pinnedRef.current = false
      setUnseen(Math.max(0, frames.length - seenRef.current))
      setAtLatest(false)
    }
  }
  const jumpToLatest = () => {
    const el = containerRef.current
    if (!el) return
    pinnedRef.current = true
    jumpingRef.current = true
    seenRef.current = frames.length
    el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' })
    setAtLatest(true)
    setUnseen(0)
  }

  useEffect(() => {
    const list = containerRef.current
    if (!list) return
    const onWheel = (event: WheelEvent) => {
      if (event.ctrlKey || event.defaultPrevented) return
      const target = event.target
      const pre = target instanceof Element ? target.closest('.sse-events pre') : null
      const delta = nestedWheelDelta(event)
      const detail = list.closest('.detail')
      const scroller = firstNestedScrollTarget([
        pre instanceof HTMLElement ? pre : null,
        list,
        detail instanceof HTMLElement ? detail : null,
      ], delta)
      if (!scroller || scroller === pre) return
      scroller.scrollTop += delta
      event.preventDefault()
    }
    list.addEventListener('wheel', onWheel, { passive: false })
    return () => list.removeEventListener('wheel', onWheel)
  }, [frames.length])

  if (!frames.length) return <div className="sse-empty">等待首个事件…</div>
  return (
    <div className="sse-body">
      <div className="sse-events" ref={containerRef} onScroll={onScroll}>
        {frames.map((frame, index) => (
          <SseEventCard key={index} frame={frame} index={index} onCopy={onCopy} />
        ))}
      </div>
      {!atLatest && (
        <button className="sse-jump-latest" onClick={jumpToLatest} title="滚动到底部并恢复自动吸附">
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M3 4l5 5 5-5" />
            <path d="M3 8.5l5 5 5-5" />
          </svg>
          <span>{unseen > 0 ? `${unseen} 条新事件` : '回到最新事件'}</span>
        </button>
      )}
    </div>
  )
}

function SseEventCard({
  frame,
  index,
  onCopy,
}: {
  frame: SseFrame
  index: number
  onCopy: (value: string, label: string) => void
}) {
  const raw = frame.hasData ? frame.data : ''
  const preRef = useRef<HTMLPreElement>(null)
  const [userExpanded, setUserExpanded] = useState<boolean | null>(null)
  const [overflows, setOverflows] = useState(false)
  const [showAll, setShowAll] = useState(false)
  const [measureKey, setMeasureKey] = useState(0)
  const expanded = userExpanded ?? !overflows
  const pretty = useMemo(() => {
    if (!raw || !expanded) return ''
    return prettyBody(raw)
  }, [raw, expanded])
  const summary = useMemo(() => (overflows ? summarizeSseData(raw) : null), [overflows, raw])
  const preview = useMemo(() => {
    if (!pretty) return null
    return showAll ? { text: pretty, hiddenLines: 0, totalLines: pretty.split('\n').length } : limitPrettyLines(pretty, SSE_PREVIEW_LINES)
  }, [pretty, showAll])

  useLayoutEffect(() => {
    if (!raw || userExpanded !== null) return
    const pre = preRef.current
    if (!pre) return
    setOverflows(pre.scrollHeight > pre.clientHeight + 1)
  }, [raw, pretty, measureKey, userExpanded])

  useEffect(() => {
    if (userExpanded !== null) return
    let frameId = 0
    const onResize = () => {
      cancelAnimationFrame(frameId)
      frameId = requestAnimationFrame(() => {
        setOverflows(false)
        setMeasureKey((key) => key + 1)
      })
    }
    window.addEventListener('resize', onResize)
    return () => {
      cancelAnimationFrame(frameId)
      window.removeEventListener('resize', onResize)
    }
  }, [userExpanded])

  const toggleExpanded = () => {
    setUserExpanded((current) => !(current ?? !overflows))
    setShowAll(false)
  }

  return (
    <article className={`sse-event${frame.pending ? ' pending' : ''}${overflows ? ' large' : ''}${overflows && !expanded ? ' collapsed' : ''}`}>
      <div
        className={`sse-event-head${overflows ? ' toggle' : ''}`}
        onClick={overflows ? (event) => {
          if ((event.target as HTMLElement).closest('button')) return
          if (window.getSelection()?.toString()) return
          toggleExpanded()
        } : undefined}
      >
        <span className="sse-sequence">#{index + 1}</span>
        <b>{frame.comments.length > 0 && !frame.hasData ? 'heartbeat' : frame.event}</b>
        {overflows && <span className="sse-size">{formatBytes(raw.length)}</span>}
        {frame.id !== null && <span>id: {frame.id || '(empty)'}</span>}
        {frame.retry !== null && <span>retry: {frame.retry}ms</span>}
        {frame.pending && <em>接收中</em>}
        <span className="sse-actions">
          {overflows && (
            <button
              className="ghost compact"
              aria-expanded={expanded}
              title={expanded ? '收起大事件' : '展开查看内容'}
              onClick={toggleExpanded}
            >{expanded ? '收起' : '展开'}</button>
          )}
          {(frame.hasData || frame.comments.length > 0) && (
            <button
              className="ghost compact sse-copy"
              title="复制该事件内容"
              onClick={() => void onCopy(frame.hasData ? prettyBody(raw) : frame.comments.join('\n'), `事件 #${index + 1}`)}
            >复制</button>
          )}
        </span>
      </div>
      {frame.comments.map((comment, commentIndex) => (
        <div className="sse-comment" key={commentIndex}>: {comment || '(heartbeat)'}</div>
      ))}
      {frame.unknownFields.map(([name, value], fieldIndex) => (
        <div className="sse-field" key={`${name}-${fieldIndex}`}><span>{name}</span>{value}</div>
      ))}
      {overflows && !expanded && summary && (summary.facts.length > 0 || summary.largeFields.length > 0) && (
        <div className="sse-summary">
          {summary.facts.map((fact) => <span className="sse-fact" key={fact}>{fact}</span>)}
          {summary.largeFields.map((field) => (
            <span className="sse-fact heavy" key={field.name}>{field.name} {formatBytes(field.bytes)}</span>
          ))}
        </div>
      )}
      {frame.hasData && expanded && (
        <>
          <pre ref={preRef}>{preview?.text || '(empty data)'}</pre>
          {preview && (preview.hiddenLines > 0 || showAll || (overflows && preview.totalLines > SSE_PREVIEW_LINES)) && (
            <div className="sse-event-foot">
              <span>
                {preview.hiddenLines > 0
                  ? `预览前 ${preview.totalLines - preview.hiddenLines} 行 · 共 ${preview.totalLines} 行`
                  : `共 ${preview.totalLines} 行`}
              </span>
              {preview.hiddenLines > 0 && (
                <button className="ghost compact" onClick={() => setShowAll(true)}>显示全部</button>
              )}
              {showAll && preview.totalLines > SSE_PREVIEW_LINES && (
                <button className="ghost compact" onClick={() => setShowAll(false)}>仅预览</button>
              )}
            </div>
          )}
        </>
      )}
    </article>
  )
}

function ImageLightbox({ src, onClose }: { src: string; onClose: () => void }) {
  const [zoom, setZoom] = useState(1)
  const [naturalWidth, setNaturalWidth] = useState(0)
  const bodyRef = useRef<HTMLDivElement>(null)

  const zoomBy = useCallback((factor: number) => {
    setZoom((current) => Math.min(10, Math.max(0.1, current * factor)))
  }, [])

  // React 的 onWheel 是 passive 的，无法 preventDefault，需要原生监听阻止页面滚动
  useEffect(() => {
    const el = bodyRef.current
    if (!el) return
    const onWheel = (event: WheelEvent) => {
      event.preventDefault()
      zoomBy(event.deltaY < 0 ? 1.2 : 1 / 1.2)
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [zoomBy])

  return (
    <div className="image-lightbox" onClick={onClose}>
      <div className="lightbox-toolbar" onClick={(event) => event.stopPropagation()}>
        <button onClick={() => zoomBy(1 / 1.2)}>－</button>
        <span>{Math.round(zoom * 100)}%</span>
        <button onClick={() => zoomBy(1.2)}>＋</button>
        <button onClick={() => setZoom(1)}>重置</button>
        <span className="lightbox-hint">滚轮缩放 · 双击切换 100%/200% · 点击空白或 Esc 关闭</span>
        <button aria-label="关闭大图" onClick={onClose}>×</button>
      </div>
      <div className="lightbox-body" ref={bodyRef} onClick={onClose}>
        <img
          src={src}
          alt="图片大图"
          onClick={(event) => event.stopPropagation()}
          onDoubleClick={() => setZoom((current) => (current === 1 ? 2 : 1))}
          onLoad={(event) => setNaturalWidth(event.currentTarget.naturalWidth)}
          style={naturalWidth ? { width: naturalWidth * zoom } : undefined}
        />
      </div>
    </div>
  )
}

export default App
