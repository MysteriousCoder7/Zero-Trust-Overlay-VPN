import React, { useState, useEffect, useCallback } from 'react';
import './App.css';

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8080';

function App() {
  const [services, setServices] = useState([]);
  const [messages, setMessages] = useState([]);
  const [logs, setLogs] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [newServiceName, setNewServiceName] = useState('');
  const [fromService, setFromService] = useState('');
  const [toService, setToService] = useState('');
  const [messageContent, setMessageContent] = useState('');
  const [policyFrom, setPolicyFrom] = useState('');
  const [policyTo, setPolicyTo] = useState('');
  const [policyAllowed, setPolicyAllowed] = useState(true);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('services');

  // Fetch services
  const fetchServices = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/api/services`);
      const data = await response.json();
      setServices(data.services || []);
    } catch (error) {
      console.error('Failed to fetch services:', error);
    }
  }, []);

  // Fetch messages
  const fetchMessages = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/api/messages`);
      const data = await response.json();
      setMessages(data.messages || []);
    } catch (error) {
      console.error('Failed to fetch messages:', error);
    }
  }, []);

  // Fetch logs
  const fetchLogs = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/api/logs`);
      const data = await response.json();
      setLogs(data.logs || []);
    } catch (error) {
      console.error('Failed to fetch logs:', error);
    }
  }, []);

  // Fetch policies
  const fetchPolicies = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/api/policies`);
      const data = await response.json();
      setPolicies(data.policies || []);
    } catch (error) {
      console.error('Failed to fetch policies:', error);
    }
  }, []);

  // Create service
  const createService = async (e) => {
    e.preventDefault();
    if (!newServiceName) return;

    setLoading(true);
    try {
      const response = await fetch(`${API_URL}/api/services/create`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: newServiceName }),
      });

      if (response.ok) {
        setNewServiceName('');
        fetchServices();
        fetchLogs();
      } else {
        const error = await response.text();
        alert(`Failed to create service: ${error}`);
      }
    } catch (error) {
      alert(`Error: ${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Delete service
  const deleteService = async (name) => {
    if (!window.confirm(`Delete service "${name}"?`)) return;

    try {
      await fetch(`${API_URL}/api/services/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name }),
      });
      fetchServices();
      fetchLogs();
    } catch (error) {
      alert(`Error: ${error.message}`);
    }
  };

  // Send message
  const sendMessage = async (e) => {
    e.preventDefault();
    if (!fromService || !toService || !messageContent) return;

    setLoading(true);
    try {
      const response = await fetch(`${API_URL}/api/messages/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          from: fromService,
          to: toService,
          content: messageContent,
        }),
      });

      if (response.ok) {
        setMessageContent('');
        setTimeout(() => {
          fetchMessages();
          fetchLogs();
        }, 500);
      } else {
        const error = await response.text();
        alert(`Failed to send message: ${error}`);
      }
    } catch (error) {
      alert(`Error: ${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Add policy
  const addPolicy = async (e) => {
    e.preventDefault();
    if (!policyFrom || !policyTo) return;

    setLoading(true);
    try {
      const response = await fetch(`${API_URL}/api/policies/add`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          from: policyFrom,
          to: policyTo,
          allowed: policyAllowed,
        }),
      });

      if (response.ok) {
        setPolicyFrom('');
        setPolicyTo('');
        setPolicyAllowed(true);
        fetchPolicies();
        fetchLogs();
      } else {
        const error = await response.text();
        alert(`Failed to add policy: ${error}`);
      }
    } catch (error) {
      alert(`Error: ${error.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Remove policy
  const removePolicy = async (from, to) => {
    if (!window.confirm(`Remove policy: ${from} → ${to}?`)) return;

    try {
      const response = await fetch(`${API_URL}/api/policies/remove`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ from, to }),
      });

      if (response.ok) {
        fetchPolicies();
        fetchLogs();
      } else {
        const error = await response.text();
        alert(`Failed to remove policy: ${error}`);
      }
    } catch (error) {
      alert(`Error: ${error.message}`);
    }
  };

  // Setup WebSocket for live logs
  useEffect(() => {
    const ws = new WebSocket(`ws://localhost:8080/api/ws`);
    
    ws.onmessage = (event) => {
      const log = JSON.parse(event.data);
      setLogs((prev) => [...prev, log]);
    };

    ws.onerror = (error) => {
      console.error('WebSocket error:', error);
    };

    return () => ws.close();
  }, []);

  // Initial data fetch
  useEffect(() => {
    fetchServices();
    fetchMessages();
    fetchLogs();
    fetchPolicies();

    const interval = setInterval(() => {
      fetchServices();
      fetchMessages();
      fetchPolicies();
    }, 3000);

    return () => clearInterval(interval);
  }, [fetchServices, fetchMessages, fetchLogs, fetchPolicies]);

  return (
    <div className="App">
      <header className="App-header">
        <h1>🔒 Zero-Trust VPN Web Interface</h1>
        <p>Identity-based secure service communication</p>
      </header>

      <div className="tabs">
        <button
          className={activeTab === 'services' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('services')}
        >
          Services ({services.length})
        </button>
        <button
          className={activeTab === 'messages' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('messages')}
        >
          Messages ({messages.length})
        </button>
        <button
          className={activeTab === 'logs' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('logs')}
        >
          Logs ({logs.length})
        </button>
        <button
          className={activeTab === 'policies' ? 'tab active' : 'tab'}
          onClick={() => setActiveTab('policies')}
        >
          Policies ({policies.length})
        </button>
      </div>

      <div className="content">
        {activeTab === 'services' && (
          <div className="tab-content">
            <div className="section">
              <h2>Create New Service</h2>
              <form onSubmit={createService} className="create-form">
                <input
                  type="text"
                  placeholder="Service name (e.g., frontend, backend)"
                  value={newServiceName}
                  onChange={(e) => setNewServiceName(e.target.value)}
                  disabled={loading}
                />
                <button type="submit" disabled={loading || !newServiceName}>
                  {loading ? 'Creating...' : '+ Create Service'}
                </button>
              </form>
            </div>

            <div className="section">
              <h2>Active Services</h2>
              <div className="services-grid">
                {services.length === 0 ? (
                  <p className="empty-state">No services running. Create one to get started!</p>
                ) : (
                  services.map((service) => (
                    <div key={service.name} className="service-card">
                      <div className="service-header">
                        <h3>{service.name}</h3>
                        <span className={`status ${service.status}`}>
                          {service.status}
                        </span>
                      </div>
                      <div className="service-details">
                        <div className="detail">
                          <span className="label">Port:</span>
                          <span className="value">{service.port}</span>
                        </div>
                        <div className="detail">
                          <span className="label">Node ID:</span>
                          <span className="value mono">{service.nodeId?.substring(0, 12)}...</span>
                        </div>
                        <div className="detail">
                          <span className="label">Created:</span>
                          <span className="value">{new Date(service.createdAt).toLocaleTimeString()}</span>
                        </div>
                      </div>
                      <button
                        className="delete-btn"
                        onClick={() => deleteService(service.name)}
                      >
                        Delete
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'messages' && (
          <div className="tab-content">
            <div className="section">
              <h2>Send Message</h2>
              <form onSubmit={sendMessage} className="message-form">
                <div className="form-row">
                  <select
                    value={fromService}
                    onChange={(e) => setFromService(e.target.value)}
                    disabled={loading || services.length === 0}
                  >
                    <option value="">From service...</option>
                    {services.map((s) => (
                      <option key={s.name} value={s.name}>
                        {s.name}
                      </option>
                    ))}
                  </select>
                  <span className="arrow">→</span>
                  <select
                    value={toService}
                    onChange={(e) => setToService(e.target.value)}
                    disabled={loading || services.length === 0}
                  >
                    <option value="">To service...</option>
                    {services.map((s) => (
                      <option key={s.name} value={s.name}>
                        {s.name}
                      </option>
                    ))}
                  </select>
                </div>
                <input
                  type="text"
                  placeholder="Message content..."
                  value={messageContent}
                  onChange={(e) => setMessageContent(e.target.value)}
                  disabled={loading || services.length === 0}
                />
                <button
                  type="submit"
                  disabled={loading || !fromService || !toService || !messageContent}
                >
                  {loading ? 'Sending...' : '📤 Send Message'}
                </button>
              </form>
            </div>

            <div className="section">
              <h2>Message History</h2>
              <div className="messages-list">
                {messages.length === 0 ? (
                  <p className="empty-state">No messages sent yet.</p>
                ) : (
                  [...messages].reverse().map((msg) => (
                    <div key={msg.id} className={`message-item ${msg.status}`}>
                      <div className="message-header">
                        <span className="from">{msg.from}</span>
                        <span className="arrow">→</span>
                        <span className="to">{msg.to}</span>
                        <span className={`status-badge ${msg.status}`}>
                          {msg.status}
                        </span>
                        <span className="time">
                          {new Date(msg.sentAt).toLocaleTimeString()}
                        </span>
                      </div>
                      <div className="message-content">{msg.content}</div>
                      {msg.error && (
                        <div className="message-error">Error: {msg.error}</div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'logs' && (
          <div className="tab-content">
            <div className="section">
              <h2>System Logs (Live)</h2>
              <div className="logs-container">
                {logs.length === 0 ? (
                  <p className="empty-state">No logs yet.</p>
                ) : (
                  [...logs].reverse().map((log, index) => (
                    <div key={index} className={`log-entry ${log.level}`}>
                      <span className="log-time">
                        {new Date(log.timestamp).toLocaleTimeString()}
                      </span>
                      <span className={`log-level ${log.level}`}>
                        {log.level.toUpperCase()}
                      </span>
                      <span className="log-service">[{log.service}]</span>
                      <span className="log-event">{log.event}:</span>
                      <span className="log-details">{log.details}</span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'policies' && (
          <div className="tab-content">
            <div className="section">
              <h2>Add Policy Rule</h2>
              <form onSubmit={addPolicy} className="policy-form">
                <div className="form-row">
                  <input
                    type="text"
                    placeholder="From service..."
                    value={policyFrom}
                    onChange={(e) => setPolicyFrom(e.target.value)}
                    disabled={loading}
                  />
                  <span className="arrow">→</span>
                  <input
                    type="text"
                    placeholder="To service..."
                    value={policyTo}
                    onChange={(e) => setPolicyTo(e.target.value)}
                    disabled={loading}
                  />
                  <select
                    value={policyAllowed}
                    onChange={(e) => setPolicyAllowed(e.target.value === 'true')}
                    disabled={loading}
                  >
                    <option value="true">✓ Allow</option>
                    <option value="false">✗ Deny</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={loading || !policyFrom || !policyTo}
                >
                  {loading ? 'Adding...' : '+ Add Policy'}
                </button>
              </form>
            </div>

            <div className="section">
              <h2>Active Policies</h2>
              <div className="policies-list">
                {policies.length === 0 ? (
                  <p className="empty-state">No policies defined.</p>
                ) : (
                  <div className="policies-grid">
                    {policies.map((policy, index) => (
                      <div
                        key={index}
                        className={`policy-item ${policy.allowed ? 'allowed' : 'denied'}`}
                      >
                        <div className="policy-header">
                          <span className={`policy-icon ${policy.allowed ? 'allowed' : 'denied'}`}>
                            {policy.allowed ? '✓' : '✗'}
                          </span>
                          <div className="policy-route">
                            <span className="from">{policy.from}</span>
                            <span className="arrow">→</span>
                            <span className="to">{policy.to}</span>
                          </div>
                          <span className={`policy-badge ${policy.allowed ? 'allowed' : 'denied'}`}>
                            {policy.allowed ? 'ALLOW' : 'DENY'}
                          </span>
                        </div>
                        <button
                          className="remove-policy-btn"
                          onClick={() => removePolicy(policy.from, policy.to)}
                        >
                          Remove
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;
