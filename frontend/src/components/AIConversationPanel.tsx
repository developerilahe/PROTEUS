/**
 * PEEP-05D: Contextual AI Investigation Assistant
 *
 * Conversational AI panel integrated into the scan workspace. Provides
 * evidence-grounded Q&A over persisted investigation data through the
 * existing AI gateway. All state is client-side only; backend is the
 * authoritative source for provider selection, authorization and quotas.
 */
import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';
import { ArrowLeft, Plus, Send, Trash2 } from 'lucide-react';
import { apiFetch } from '../api/client.ts';
import { readCsrfToken } from '../api/auth.ts';
import {
  isAiRequestAllowed,
  normalizeOrgAiSettings,
  orgAiStateSummary,
  orgAiStatusNotice,
  type OrgAiStateSummary,
} from '../lib/orgAi.ts';
import type {
  AiChatMessageDto,
  AiChatRequestDto,
  AiChatResponseDto,
  AiContextSource,
  AiCitationDto,
} from '../types/proteus-api.ts';

interface AIConversationPanelProps {
  organizationId: string;
  investigationId: string;
  contextSource?: AiContextSource;
}

interface ConversationListItem {
  conversation_id: string;
  title: string;
  status: string;
  version: number;
  created_at: string | null;
  updated_at: string | null;
  turn_count: number;
}

export function AIConversationPanel({
  organizationId,
  investigationId,
  contextSource = 'investigation',
}: AIConversationPanelProps) {
  const [conversations, setConversations] = useState<ConversationListItem[]>([]);
  const [currentConversationId, setCurrentConversationId] = useState<string | null>(null);
  const [currentTurns, setCurrentTurns] = useState<AiChatMessageDto[]>([]);
  const [questionInput, setQuestionInput] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [orgAiState, setOrgAiState] = useState<OrgAiStateSummary | null>(null);

  const messageEndRef = useRef<HTMLDivElement>(null);

  // All organization-scoped endpoints require the tenant header.
  const orgFetch = useCallback((path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set('X-Organization-Id', organizationId);
    return apiFetch(path, { ...init, headers });
  }, [organizationId]);

  // Load conversations for this investigation
  useEffect(() => {
    let active = true;
    async function loadConversations() {
      try {
        const response = await orgFetch(
          `/api/organizations/${organizationId}/ai/conversations?investigation_id=${encodeURIComponent(investigationId)}`,
          { credentials: 'include' },
        );
        if (!response.ok) {
          if (active) setError(`Failed to load conversations: HTTP ${response.status}`);
          return;
        }
        const data = await response.json();
        if (active) setConversations(data.conversations || []);
      } catch (err) {
        if (active) setError('Failed to load conversations');
      }
    }
    loadConversations();
    return () => {
      active = false;
    };
  }, [organizationId, investigationId]);

  // Load org AI state
  useEffect(() => {
    let active = true;
    async function loadOrgAiState() {
      try {
        const response = await orgFetch(
          `/api/organizations/${organizationId}/ai/settings`,
          { credentials: 'include' },
        );
        if (!response.ok) return;
        const data = await response.json();
        if (active) setOrgAiState(orgAiStateSummary(normalizeOrgAiSettings(data)));
      } catch {
        // Silent failure - org AI state is optional
      }
    }
    loadOrgAiState();
    return () => {
      active = false;
    };
  }, [organizationId]);

  const orgAiBlocked = orgAiState ? !isAiRequestAllowed(orgAiState.status) : true;

  const openConversation = (conversationId: string) => {
    const conv = conversations.find((c) => c.conversation_id === conversationId);
    if (conv) {
      setCurrentConversationId(conversationId);
      setCurrentTurns([]);
      loadConversationTurns(conversationId);
    }
  };

  const loadConversationTurns = async (conversationId: string) => {
    try {
      const response = await orgFetch(
        `/api/organizations/${organizationId}/ai/conversations/${conversationId}/turns`,
        { credentials: 'include' },
      );
      if (!response.ok) {
        setError(`Failed to load conversation: HTTP ${response.status}`);
        return;
      }
      const data = await response.json();
      setCurrentTurns(data.turns || []);
    } catch (err) {
      setError('Failed to load conversation turns');
    }
  };

  const createConversation = async () => {
    try {
      const response = await orgFetch(
        `/api/organizations/${organizationId}/ai/conversations`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({
            investigation_id: investigationId,
            title: `Investigation ${investigationId.slice(-8)}`,
          }),
        },
      );
      if (!response.ok) {
        setError(`Failed to create conversation: HTTP ${response.status}`);
        return;
      }
      const data = await response.json();
      // Backend returns the conversation DTO directly (not wrapped).
      const conv = data.conversation ?? data;
      setConversations((prev) => [
        conv,
        ...prev.filter((c) => c.conversation_id !== conv.conversation_id),
      ]);
      setCurrentConversationId(conv.conversation_id);
      setCurrentTurns([]);
      loadConversationTurns(conv.conversation_id);
    } catch (err) {
      setError('Failed to create conversation');
    }
  };

  const deleteConversation = async (conversationId: string) => {
    try {
      const response = await orgFetch(
        `/api/organizations/${organizationId}/ai/conversations/${conversationId}`,
        { method: 'DELETE', credentials: 'include' },
      );
      if (!response.ok) {
        setError(`Failed to delete conversation: HTTP ${response.status}`);
        return;
      }
      setConversations((prev) => prev.filter((c) => c.conversation_id !== conversationId));
      if (currentConversationId === conversationId) {
        setCurrentConversationId(null);
        setCurrentTurns([]);
      }
    } catch (err) {
      setError('Failed to delete conversation');
    }
  };

  const sendQuestion = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!questionInput.trim() || loading || orgAiBlocked) return;

    const question = questionInput.trim();
    setQuestionInput('');
    setLoading(true);
    setError(null);

    const request: AiChatRequestDto = {
      investigation_id: investigationId,
      conversation_id: currentConversationId,
      question,
    };

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    const csrf = readCsrfToken();
    if (csrf) headers['X-CSRF-Token'] = csrf;

    try {
      const response = await orgFetch('/api/ai/chat', {
        method: 'POST',
        headers,
        credentials: 'include',
        body: JSON.stringify(request),
      });

      if (!response.ok) {
        const detail = await response.text();
        setError(`AI error: ${detail}`);
        return;
      }

      const data: AiChatResponseDto = await response.json();

      // Update conversation list
      setConversations((prev) =>
        prev.map((c) =>
          c.conversation_id === data.conversation_id
            ? { ...c, turn_count: data.turn_count }
            : c,
        ),
      );

      setCurrentConversationId(data.conversation_id);
      setCurrentTurns([...currentTurns, data.turn]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI request failed');
    } finally {
      setLoading(false);
    }
  };

  const statusNotice = orgAiState ? orgAiStatusNotice(orgAiState.status) : null;

  return (
    <div className="ai-conversation-panel">
      <div className="ai-panel-header">
        <div className="ai-header-left">
          <h3 className="ai-panel-title">AI Investigation Assistant</h3>
          <p className="ai-panel-subtitle">
            Context-aware analysis of investigation evidence
          </p>
        </div>
        <div className="ai-header-actions">
          <button
            type="button"
            className="ai-btn ai-btn-new"
            disabled={loading || orgAiBlocked}
            onClick={createConversation}
            title="New conversation"
          >
            <Plus size={16} /> New
          </button>
          <button
            type="button"
            className={`ai-btn ai-btn-stats ${orgAiBlocked ? 'ai-btn-disabled' : ''}`}
            disabled={orgAiBlocked}
            title={statusNotice ? statusNotice.message : 'AI status unavailable'}
          >
            <span className="ai-status-badge">
              {statusNotice ? statusNotice.label : 'Unknown'}
            </span>
          </button>
        </div>
      </div>

      {orgAiState && orgAiState.status !== 'AVAILABLE' && statusNotice && (
        <div className="ai-state-banner ai-state-blocked">
          <span className="ai-state-label">{statusNotice.label}</span>
          <span className="ai-state-message">
            {statusNotice.message}
          </span>
        </div>
      )}

      <div className="ai-conversations-list">
        <div className="ai-list-header">
          <span className="ai-list-title">Saved Conversations</span>
          <button
            type="button"
            className="ai-btn ai-btn-sm ai-btn-new"
            disabled={loading || orgAiBlocked}
            onClick={createConversation}
          >
            <Plus size={14} /> New
          </button>
        </div>
        <div className="ai-conversations-list-body">
          {conversations.length === 0 ? (
            <div className="ai-empty-state">
              <p>No saved conversations yet.</p>
              <p className="ai-empty-hint">
                Start a new conversation to ask questions about this investigation.
              </p>
            </div>
          ) : (
            conversations.map((conv) => (
              <button
                key={conv.conversation_id}
                type="button"
                className={`ai-conversation-item ${
                  currentConversationId === conv.conversation_id ? 'is-active' : ''
                }`}
                onClick={() => openConversation(conv.conversation_id)}
              >
                <div className="ai-conv-title">{conv.title}</div>
                <div className="ai-conv-meta">
                  <span>{conv.turn_count} turn{conv.turn_count !== 1 ? 's' : ''}</span>
                  <span>
                    {new Date(conv.updated_at || conv.created_at || '').toLocaleDateString()}
                  </span>
                </div>
                <button
                  type="button"
                  className="ai-btn-delete"
                  onClick={(e) => {
                    e.stopPropagation();
                    deleteConversation(conv.conversation_id);
                  }}
                  title="Delete conversation"
                >
                  <Trash2 size={14} />
                </button>
              </button>
            ))
          )}
        </div>
      </div>

      {currentConversationId && currentTurns !== undefined && (
        <div className="ai-conversation-view">
          <div className="ai-conv-header">
            <button
              type="button"
              className="ai-btn-back"
              onClick={() => {
                setCurrentConversationId(null);
                setCurrentTurns([]);
              }}
            >
              <ArrowLeft size={16} /> Back to conversations
            </button>
            <h3 className="ai-conv-title">
              {conversations.find((c) => c.conversation_id === currentConversationId)?.title ||
                'Investigation Report'}
            </h3>
          </div>

          <div className="ai-messages-container" ref={messageEndRef}>
            {currentTurns.map((turn) => (
              <div
                key={turn.turn_id}
                className={`ai-message ai-message-${turn.role}`}
              >
                <div className="ai-message-header">
                  <span className="ai-message-role">
                    {turn.role === 'user' ? 'You' : 'PROTEUS AI'}
                  </span>
                  <span className="ai-message-time">
                    {turn.timestamp
                      ? new Date(turn.timestamp).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })
                      : ''}
                  </span>
                </div>
                <div className="ai-message-content">
                  <p>{turn.text}</p>
                </div>
                {turn.role === 'assistant' && turn.citations && turn.citations.length > 0 && (
                  <div className="ai-citations">
                    <span className="ai-citations-label">Evidence:</span>
                    {turn.citations.map((citation) => (
                      <span
                        key={citation.observation_id}
                        className="ai-citation"
                        title={`Evidence ${citation.observation_id} ${citation.permitted ? 'authorized' : 'not authorized'}`}
                      >
                        [{citation.observation_id}]
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>

          <div ref={messageEndRef} />

          <form className="ai-ask-form" onSubmit={sendQuestion}>
            <div className="ai-ask-input-wrapper">
              <input
                type="text"
                className="ai-ask-input"
                placeholder="Ask a question about this investigation..."
                value={questionInput}
                onChange={(e) => setQuestionInput(e.target.value)}
                disabled={loading || orgAiBlocked}
              />
              <button
                type="submit"
                className="ai-btn ai-btn-send"
                disabled={loading || orgAiBlocked || !questionInput.trim()}
              >
                <Send size={18} />
              </button>
            </div>
          </form>

          {error && <div className="ai-error-box">{error}</div>}
        </div>
      )}
    </div>
  );
}

export default AIConversationPanel;
