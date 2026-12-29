/**
 * Subhas Sangha Club Kumarghat
 * Official Unified Client API & Data Engine
 * Synchronizes seamlessly with Express/SQLite backend and provides robust offline persistence.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ClubAPI = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {

  // Explicit production API override (set <meta name="club-api-base" content="https://your-backend-host">
  // or window.CLUB_API_BASE = "https://your-backend-host" when frontend is hosted statically e.g. GitHub Pages).
  const EXPLICIT_API_BASE = (function () {
    if (typeof window === 'undefined') return '';
    try {
      let candidate = '';
      if (typeof window.CLUB_API_BASE === 'string' && window.CLUB_API_BASE.trim()) {
        candidate = window.CLUB_API_BASE.trim();
      } else if (typeof document !== 'undefined') {
        const host = (window.location && window.location.hostname || '').toLowerCase();
        const isLocalDev = !host || host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
        if (!isLocalDev) {
          const meta = document.querySelector('meta[name="club-api-base"]');
          if (meta && meta.content && meta.content.trim()) {
            candidate = meta.content.trim();
          }
        }
      }
      if (candidate) {
        const parsed = new URL(candidate);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          return parsed.origin + parsed.pathname.replace(/\/+$/, '');
        }
      }
    } catch (e) {}
    return '';
  })();

  const IS_STATIC_HOST_NO_BACKEND = (function () {
    if (EXPLICIT_API_BASE || typeof window === 'undefined' || !window.location) return false;
    const host = (window.location.hostname || '').toLowerCase();
    return host.endsWith('.github.io') || host.endsWith('.web.app') || host.endsWith('.firebaseapp.com');
  })();

  const API_BASE = (function () {
    if (EXPLICIT_API_BASE) return EXPLICIT_API_BASE;
    if (typeof window !== 'undefined' && window.location) {
      const port = window.location.port;
      const protocol = window.location.protocol;
      const hostname = window.location.hostname || 'localhost';
      // Local static dev servers / file:// route to local Express server on port 8080
      const staticDevPorts = new Set(['5500', '5501', '5173', '5174', '3000', '4173']);
      if ((protocol === 'http:' || protocol === 'https:') && !staticDevPorts.has(port)) {
        return window.location.origin;
      }
      const targetProto = (protocol && protocol.startsWith('http')) ? protocol : 'http:';
      return `${targetProto}//${hostname}:8080`;
    }
    return 'http://localhost:8080';
  })();

  function resolveAssetUrl(url) {
    if (!url || typeof url !== 'string') return '';
    const trimmed = url.trim();
    if (/^(https?:|data:|blob:)/i.test(trimmed)) return trimmed;
    if (trimmed.startsWith('/uploads/')) return `${API_BASE}${trimmed}`;
    return trimmed;
  }

  function makeFriendlyHttpError(status, rawText, endpoint) {
    const looksHtml = /<\s*(!doctype|html|head|body)/i.test(rawText || '');
    const mentionsGhPages = /there isn'?t a github pages site here/i.test(rawText || '');
    if (IS_STATIC_HOST_NO_BACKEND || mentionsGhPages) {
      const err = new Error('The live backend API server is not connected to this static site yet. Please deploy the Express backend and set the production API URL.');
      err.code = 'STATIC_HOST_NO_BACKEND';
      err.status = status;
      return err;
    }
    if (status === 404) {
      const err = new Error(`Service endpoint not found (HTTP 404). Please verify the backend server URL is configured correctly.`);
      err.code = 'HTTP_404';
      err.status = 404;
      return err;
    }
    if (status === 405) {
      const err = new Error('This hosting server does not support API requests (HTTP 405). The frontend must be connected to the deployed Express backend.');
      err.code = 'HTTP_405';
      err.status = 405;
      return err;
    }
    if (status === 502 || status === 503 || status === 504) {
      const err = new Error(`The club server is temporarily unavailable (HTTP ${status}). Please try again shortly.`);
      err.code = 'SERVER_UNAVAILABLE';
      err.status = status;
      return err;
    }
    const safeMsg = looksHtml ? `Server returned an unexpected error (HTTP ${status}). Please try again later.` : (rawText && rawText.length <= 240 ? rawText.trim() : `Request failed (HTTP ${status}).`);
    const err = new Error(safeMsg);
    err.status = status;
    return err;
  }

  const TOKEN_KEY = 'ss_admin_token';
  const USER_KEY = 'ss_admin_user';

  function getToken() {
    try {
      return localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY) || '';
    } catch (e) {
      return '';
    }
  }

  function setSession(token, user, rememberMe = true) {
    try {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(USER_KEY);
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(USER_KEY);
      const store = rememberMe ? localStorage : sessionStorage;
      store.setItem(TOKEN_KEY, token);
      store.setItem(USER_KEY, JSON.stringify(user));
    } catch (e) {}
  }

  function clearSession() {
    try {
      localStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(USER_KEY);
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(USER_KEY);
    } catch (e) {}
  }

  function getCurrentUser() {
    try {
      const u = localStorage.getItem(USER_KEY) || sessionStorage.getItem(USER_KEY);
      return u ? JSON.parse(u) : null;
    } catch (e) {
      return null;
    }
  }

  // Empty baseline fallback (no fake/demo club names, donations, or fabricated statistics)
  const FALLBACK_DATA = {
    website_settings: {
      hero_title: 'A Tradition of Devotion, A Community of Unity.',
      hero_eyebrow: 'Faith · Unity · Service',
      hero_description: 'Welcome to Subhas Sangha, Kumarghat, Tripura. We celebrate the spirit of Durga Puja while bringing people together through culture, social welfare and community service.',
      about_heading: 'More Than a Club. A Family.',
      about_text: 'Rooted in Kumarghat, Subhas Sangha brings together devotion, tradition and service since 1979.',
      club_phone: '',
      club_email: '',
      club_address: 'Subhas Sangha, Kumarghat, Unakoti District, Tripura, India',
      upi_id: '',
      upi_payee_name: 'Subhas Sangha Club Kumarghat',
      qr_code_image: 'club-logo.png',
      facebook_url: '',
      youtube_url: '',
      whatsapp_channel: '',
      footer_notice: 'ESTD. 1979 · Registration No.: 9807 · Official details verified by Managing Committee.',
      announcement_banner: ''
    },
    committee: [],
    notices: [],
    gallery_photos: [],
    dashboard_stats: {
      members: { total: 0, active: 0, pending: 0, deceased: 0, resigned: 0, expelled: 0, historical: 0 },
      notices: { total: 0, published: 0 },
      galleryPhotos: 0,
      activities: 0,
      events: { total: 0, upcoming: 0 },
      videos: 0,
      contactUnread: 0,
      admissionsPending: 0,
      bloodCamps: { totalCamps: 0, upcoming: 0, unitsCollected: 0 },
      donations: { total: 0, verifiedCount: 0, verifiedAmount: 0, pendingAmount: 0, pendingCount: 0 }
    }
  };

  async function request(endpoint, options = {}) {
    const url = `${API_BASE}${endpoint}`;
    const headers = options.headers || {};
    const token = getToken();

    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    if (!(options.body instanceof FormData) && !headers['Content-Type'] && options.method && options.method !== 'GET') {
      headers['Content-Type'] = 'application/json';
    }

    const config = {
      ...options,
      headers
    };

    const isGet = !options.method || options.method.toUpperCase() === 'GET';

    // Fail fast with a clean message when opened on GitHub Pages / Firebase static hosting with no backend configured
    if (IS_STATIC_HOST_NO_BACKEND) {
      if (isGet) {
        try {
          const cached = localStorage.getItem(`ss_cache_${endpoint}`);
          if (cached) return JSON.parse(cached);
        } catch (e) {}
      }
      const err = new Error('The live backend API server is not connected to this static site yet. Please deploy the Express backend and set the production API URL.');
      err.code = 'STATIC_HOST_NO_BACKEND';
      err.status = 404;
      throw err;
    }

    try {
      const res = await fetch(url, config);

      const contentType = res.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        const json = await res.json();
        if (!res.ok) {
          const err = new Error(json.error || `Request failed (HTTP ${res.status})`);
          err.status = res.status;
          if (json.code) err.code = json.code;
          throw err;
        }
        // Cache successful GET responses in localStorage for offline resilience
        if (isGet) {
          try {
            localStorage.setItem(`ss_cache_${endpoint}`, JSON.stringify(json));
          } catch (e) {}
        }
        return json;
      } else {
        const text = await res.text();
        if (!res.ok) {
          throw makeFriendlyHttpError(res.status, text, endpoint);
        }
        // Guard against static hosts returning HTTP 200 HTML for missing /api/* routes (e.g. SPA fallback)
        if (endpoint.startsWith('/api/') && /<\s*(!doctype|html)/i.test(text || '')) {
          throw makeFriendlyHttpError(404, text, endpoint);
        }
        return text;
      }
    } catch (err) {
      // Do NOT silently mask static-host misconfiguration on /api/gallery/albums
      if (err && err.code === 'STATIC_HOST_NO_BACKEND') {
        throw err;
      }
      // Offline / Connection Failure Resilience
      if (isGet) {
        try {
          const cached = localStorage.getItem(`ss_cache_${endpoint}`);
          if (cached) {
            console.info(`[ClubAPI] Loaded ${endpoint} from local storage cache.`);
            return JSON.parse(cached);
          }
        } catch (e) {}

        // Fallbacks for well-known endpoints if no cache is present
        if (endpoint.startsWith('/api/website-settings')) return FALLBACK_DATA.website_settings;
        if (endpoint.startsWith('/api/club-info')) return {
          club_name: 'SUBHAS SANGHA CLUB',
          club_address: FALLBACK_DATA.website_settings.club_address || '',
          club_town: '', club_district: '', club_state: '', club_pin_code: '',
          google_maps_url: '', club_phone: '', club_whatsapp: '', club_email: '', club_alt_phone: ''
        };
        if (endpoint.startsWith('/api/committee')) return FALLBACK_DATA.committee;
        if (endpoint.startsWith('/api/notices')) return FALLBACK_DATA.notices;
        if (endpoint.startsWith('/api/gallery/photos')) return FALLBACK_DATA.gallery_photos;
        if (endpoint.startsWith('/api/dashboard/stats')) return FALLBACK_DATA.dashboard_stats;
        if (endpoint.startsWith('/api/members')) return [];
        if (endpoint.startsWith('/api/donations')) return [];
        if (endpoint.startsWith('/api/audit-logs')) return [];
      }

      // Friendly error handling for mutations & network drops
      if (err.name === 'TypeError' && err.message.toLowerCase().includes('fetch')) {
        const netErr = new Error('Connection to Subhas Sangha server unavailable. Please check your internet connection or ensure the backend server is running.');
        netErr.code = 'NETWORK_ERROR';
        throw netErr;
      }
      throw err;
    }
  }

  return {
    API_BASE,
    IS_STATIC_HOST_NO_BACKEND,
    resolveAssetUrl,
    getToken,
    setSession,
    clearSession,
    getCurrentUser,

    // 1. Auth & Admin Users
    login: async (email, password, rememberMe = false) => {
      const res = await request('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password, remember_me: !!rememberMe })
      });
      if (res.token && res.user) {
        setSession(res.token, res.user, !!rememberMe);
      }
      return res;
    },

    registerAdmin: (data) => request('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(data)
    }),

    getSetupStatus: () => request('/api/auth/setup-status'),

    setupFirstSuperAdmin: (data) => request('/api/auth/setup-first-super-admin', {
      method: 'POST',
      body: JSON.stringify(data)
    }),

    validateInvitation: (invitation_code, email) => request('/api/auth/validate-invitation', {
      method: 'POST',
      body: JSON.stringify({ invitation_code, email })
    }),

    syncEmailVerification: (data) => request('/api/auth/sync-email-verification', {
      method: 'POST',
      body: JSON.stringify(data)
    }),

    firebaseLogin: async (email, uid, idToken, emailVerified = true, rememberMe = false) => {
      const res = await request('/api/auth/firebase-login', {
        method: 'POST',
        body: JSON.stringify({
          email,
          uid,
          idToken,
          email_verified: emailVerified,
          remember_me: !!rememberMe
        })
      });
      if (res.token && res.user) {
        setSession(res.token, res.user, !!rememberMe);
      }
      return res;
    },

    logout: async () => {
      try {
        await request('/api/auth/logout', { method: 'POST' });
      } catch (e) {}
      clearSession();
    },

    forgotPassword: (email) => request('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email })
    }),

    resetPassword: (token, new_password) => request('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, new_password })
    }),

    getMe: () => request('/api/auth/me'),

    getAdminUsers: () => request('/api/admin-users'),
    createAdminUser: (data) => request('/api/admin-users', { method: 'POST', body: JSON.stringify(data) }),
    approveAdminUser: (id, role) => request(`/api/admin-users/${id}/approve`, { method: 'POST', body: JSON.stringify({ role }) }),
    changeAdminUserRole: (id, role) => request(`/api/admin-users/${id}/role`, { method: 'POST', body: JSON.stringify({ role }) }),
    rejectAdminUser: (id) => request(`/api/admin-users/${id}/reject`, { method: 'POST' }),
    suspendAdminUser: (id) => request(`/api/admin-users/${id}/suspend`, { method: 'POST' }),
    getAdminInvitations: () => request('/api/admin-invitations'),
    createAdminInvitation: (data) => request('/api/admin-invitations', { method: 'POST', body: JSON.stringify(data) }),
    revokeAdminInvitation: (id) => request(`/api/admin-invitations/${id}/revoke`, { method: 'POST' }),
    deleteAdminInvitation: (id) => request(`/api/admin-invitations/${id}`, { method: 'DELETE' }),
    updateAdminUser: (id, data) => request(`/api/admin-users/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteAdminUser: (id) => request(`/api/admin-users/${id}`, { method: 'DELETE' }),
    changeAdminPassword: (current_password, new_password) => request('/api/admin-users/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password })
    }),

    // 2. Dashboard Stats
    getDashboardStats: () => request('/api/dashboard/stats'),
    getMemberStats: () => request('/api/members/stats'),

    // 3. Members
    getMembers: (params = {}) => {
      const query = new URLSearchParams(params).toString();
      return request(`/api/members${query ? '?' + query : ''}`);
    },
    getMember: (id) => request(`/api/members/${id}`),
    lookupMemberPortal: (member_id, phone) => request('/api/member-portal/lookup', { method: 'POST', body: JSON.stringify({ member_id, phone }) }),
    createMember: (data) => {
      if (data instanceof FormData) {
        return request('/api/members', { method: 'POST', body: data });
      }
      return request('/api/members', { method: 'POST', body: JSON.stringify(data) });
    },
    updateMember: (id, data) => request(`/api/members/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    uploadMemberDocument: (id, formData) => request(`/api/members/${id}/document`, { method: 'POST', body: formData }),
    deleteMemberDocument: (id) => request(`/api/members/${id}/document`, { method: 'DELETE' }),
    updateMemberStatus: (id, payload) => request(`/api/members/${id}/status`, { method: 'POST', body: JSON.stringify(payload) }),
    registerExistingMember: (data) => {
      if (data instanceof FormData) {
        return request('/api/members/register-existing', { method: 'POST', body: data });
      }
      return request('/api/members/register-existing', { method: 'POST', body: JSON.stringify(data) });
    },
    importBulkMembers: (csvData) => request('/api/members/import-bulk', { method: 'POST', body: JSON.stringify({ csvData }) }),

    // 4. Community & Social Welfare Activities
    getActivities: (params = {}) => {
      const query = new URLSearchParams(params).toString();
      return request(`/api/activities${query ? '?' + query : ''}`);
    },
    createActivity: (data) => request('/api/activities', { method: 'POST', body: JSON.stringify(data) }),
    updateActivity: (id, data) => request(`/api/activities/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteActivity: (id) => request(`/api/activities/${id}`, { method: 'DELETE' }),

    // 5. Mega Blood Donation Camps
    getBloodCamps: () => request('/api/blood-camps'),
    getBloodCamp: (id) => request(`/api/blood-camps/${id}`),
    createBloodCamp: (data) => request('/api/blood-camps', { method: 'POST', body: JSON.stringify(data) }),
    updateBloodCamp: (id, data) => request(`/api/blood-camps/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteBloodCamp: (id) => request(`/api/blood-camps/${id}`, { method: 'DELETE' }),
    getBloodDonors: (campId) => request(`/api/blood-donors${campId ? '?camp_id=' + campId : ''}`),
    registerBloodDonor: (data) => request('/api/blood-donors/register', { method: 'POST', body: JSON.stringify(data) }),

    // 6. Online Donations
    getDonations: (params = {}) => {
      const query = new URLSearchParams(params).toString();
      return request(`/api/donations${query ? '?' + query : ''}`);
    },
    submitDonation: (data) => request('/api/donations/submit', { method: 'POST', body: JSON.stringify(data) }),
    verifyDonation: (id) => request(`/api/donations/${id}/verify`, { method: 'POST' }),
    rejectDonation: (id, notes = '') => request(`/api/donations/${id}/reject`, { method: 'POST', body: JSON.stringify({ notes }) }),
    updateDonationStatus: (id, status, notes) => request(`/api/donations/${id}/status`, { method: 'POST', body: JSON.stringify({ status, notes }) }),

    // 7. Notice Board
    getNotices: (params = {}) => {
      const query = new URLSearchParams(params).toString();
      return request(`/api/notices${query ? '?' + query : ''}`);
    },
    createNotice: (data) => request('/api/notices', { method: 'POST', body: JSON.stringify(data) }),
    updateNotice: (id, data) => request(`/api/notices/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteNotice: (id) => request(`/api/notices/${id}`, { method: 'DELETE' }),

    // 8. WhatsApp Distribution
    getWhatsAppSettings: () => request('/api/whatsapp/settings'),
    updateWhatsAppSettings: (data) => request('/api/whatsapp/settings', { method: 'POST', body: JSON.stringify(data) }),
    publishAndSendWhatsApp: (noticeId) => request(`/api/notices/${noticeId}/publish-and-whatsapp`, { method: 'POST' }),
    getWhatsAppLogs: () => request('/api/whatsapp/logs'),

    // 9. Photo Gallery & Albums
    getGalleryAlbums: (includeAll = false) => request('/api/gallery/albums' + (includeAll ? '?include_all=1' : '')),
    getGalleryAlbum: (id, includeAll = false) => request(`/api/gallery/albums/${encodeURIComponent(id)}${includeAll ? '?include_all=1' : ''}`),
    createGalleryAlbum: (data) => request('/api/gallery/albums', { method: 'POST', body: JSON.stringify(data) }),
    updateGalleryAlbum: (id, data) => request(`/api/gallery/albums/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteGalleryAlbum: (id) => request(`/api/gallery/albums/${id}`, { method: 'DELETE' }),
    getGalleryPhotos: (params = {}) => {
      const query = new URLSearchParams(params).toString();
      return request(`/api/gallery/photos${query ? '?' + query : ''}`);
    },
    uploadGalleryPhotos: (formData) => request('/api/gallery/photos', { method: 'POST', body: formData }),
    uploadGalleryPhotoWithProgress: (formData, onProgress) => new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_BASE}/api/gallery/photos`, true);
      const token = getToken();
      if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`);
      if (xhr.upload && typeof onProgress === 'function') {
        xhr.upload.onprogress = (evt) => {
          if (evt.lengthComputable && evt.total > 0) {
            onProgress(Math.round((evt.loaded / evt.total) * 100));
          }
        };
      }
      xhr.onload = () => {
        let data = null;
        try { data = JSON.parse(xhr.responseText); } catch (_) {}
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data || { success: true });
        } else {
          reject(new Error((data && data.error) || `Upload failed (HTTP ${xhr.status})`));
        }
      };
      xhr.onerror = () => reject(new Error('Network error while uploading photo. Check connection and retry.'));
      xhr.ontimeout = () => reject(new Error('Upload timed out. Please retry.'));
      xhr.timeout = 120000;
      xhr.send(formData);
    }),
    updateGalleryPhoto: (id, data) => request(`/api/gallery/photos/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteGalleryPhoto: (id) => request(`/api/gallery/photos/${id}`, { method: 'DELETE' }),

    // 10. Website Content & Branding Settings
    getWebsiteSettings: () => request('/api/website-settings'),
    updateWebsiteSettings: (data) => request('/api/website-settings', { method: 'POST', body: JSON.stringify(data) }),
    getClubInfo: () => request('/api/club-info'),
    updateClubInfo: (data) => request('/api/club-info', { method: 'POST', body: JSON.stringify(data) }),
    clearClubInfoField: (field) => request(`/api/club-info/${encodeURIComponent(field)}`, { method: 'DELETE' }),
    getPaymentSettings: () => request('/api/payment-settings'),
    updatePaymentSettings: (data) => request('/api/payment-settings', { method: 'POST', body: JSON.stringify(data) }),
    uploadFile: (file) => {
      const formData = new FormData();
      formData.append('file', file);
      return request('/api/upload', { method: 'POST', body: formData });
    },

    // 11. Activity Logs
    getAuditLogs: (params = {}) => {
      const query = new URLSearchParams(params).toString();
      return request(`/api/audit-logs${query ? '?' + query : ''}`);
    },

    // 12. Backup & System Info
    getBackupInfo: () => request('/api/backup/info'),

    // 13. Managing Committee
    getCommittee: async () => {
      try {
        const list = await request('/api/committee');
        if (list && Array.isArray(list) && list.length > 0) {
          try {
            localStorage.setItem('ss_committee', JSON.stringify(list));
            localStorage.setItem('ss_cache_/api/committee', JSON.stringify(list));
          } catch (e) {}
        }
        return list;
      } catch (err) {
        try {
          const cached = localStorage.getItem('ss_committee') || localStorage.getItem('ss_cache_/api/committee');
          if (cached) return JSON.parse(cached);
        } catch (e) {}
        return FALLBACK_DATA.committee;
      }
    },
    createCommittee: async (data) => {
      const res = await request('/api/committee', { method: 'POST', body: JSON.stringify(data) });
      try {
        const cached = localStorage.getItem('ss_committee') || localStorage.getItem('ss_cache_/api/committee');
        let list = cached ? JSON.parse(cached) : FALLBACK_DATA.committee.slice();
        list.push({ id: (res && res.id) ? res.id : Date.now(), display_order: list.length + 1, ...data });
        localStorage.setItem('ss_committee', JSON.stringify(list));
        localStorage.setItem('ss_cache_/api/committee', JSON.stringify(list));
      } catch (e) {}
      return res;
    },
    updateCommittee: async (id, data) => {
      const res = await request(`/api/committee/${id}`, { method: 'PUT', body: JSON.stringify(data) });
      try {
        const cached = localStorage.getItem('ss_committee') || localStorage.getItem('ss_cache_/api/committee');
        let list = cached ? JSON.parse(cached) : FALLBACK_DATA.committee.slice();
        const idx = list.findIndex(m => m.id == id);
        if (idx !== -1) {
          list[idx] = { ...list[idx], ...data };
          localStorage.setItem('ss_committee', JSON.stringify(list));
          localStorage.setItem('ss_cache_/api/committee', JSON.stringify(list));
        }
      } catch (e) {}
      return res;
    },
    deleteCommittee: async (id) => {
      const res = await request(`/api/committee/${id}`, { method: 'DELETE' });
      try {
        const cached = localStorage.getItem('ss_committee') || localStorage.getItem('ss_cache_/api/committee');
        if (cached) {
          let list = JSON.parse(cached);
          list = list.filter(m => m.id != id);
          localStorage.setItem('ss_committee', JSON.stringify(list));
          localStorage.setItem('ss_cache_/api/committee', JSON.stringify(list));
        }
      } catch (e) {}
      return res;
    },

    // 14. Admissions
    getAdmissions: () => request('/api/admissions'),
    updateAdmissionStatus: (id, status) => request(`/api/admissions/${id}/status`, { method: 'PUT', body: JSON.stringify({ status }) }),
    verifyStudentAdmission: (id, verification_status, note = '') => request(`/api/admissions/${id}/verify-student`, { method: 'POST', body: JSON.stringify({ verification_status, note }) }),
    submitMemberRenewal: (data) => request('/api/members/renew', { method: 'POST', body: JSON.stringify(data) }),
    deleteAdmission: (id) => request(`/api/admissions/${id}`, { method: 'DELETE' }),

    // 15. Contact Messages
    submitContactMessage: (data) => request('/api/contact', { method: 'POST', body: JSON.stringify(data) }),
    getContactMessages: () => request('/api/contact-messages'),
    updateContactMessage: (id, data) => request(`/api/contact-messages/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteContactMessage: (id) => request(`/api/contact-messages/${id}`, { method: 'DELETE' }),

    // 16. Events & Programs
    getEvents: () => request('/api/events'),
    createEvent: (data) => request('/api/events', { method: 'POST', body: JSON.stringify(data) }),
    updateEvent: (id, data) => request(`/api/events/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteEvent: (id) => request(`/api/events/${id}`, { method: 'DELETE' }),

    // 17. Video Gallery
    getVideos: () => request('/api/videos'),
    createVideo: (data) => {
      if (data instanceof FormData) return request('/api/videos', { method: 'POST', body: data });
      return request('/api/videos', { method: 'POST', body: JSON.stringify(data) });
    },
    updateVideo: (id, data) => request(`/api/videos/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteVideo: (id) => request(`/api/videos/${id}`, { method: 'DELETE' }),

    // 18. Annual Durga Puja Information
    getDurgaPuja: () => request('/api/durga-puja'),
    createDurgaPuja: (data) => request('/api/durga-puja', { method: 'POST', body: JSON.stringify(data) }),
    updateDurgaPuja: (id, data) => request(`/api/durga-puja/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteDurgaPuja: (id) => request(`/api/durga-puja/${id}`, { method: 'DELETE' }),

    // 19. Finance Ledger (Income & Expenses) & Reports
    getFinanceTransactions: (params = {}) => {
      const qs = new URLSearchParams(params).toString();
      return request('/api/finance/transactions' + (qs ? '?' + qs : ''));
    },
    getFinanceSummary: () => request('/api/finance/summary'),
    createFinanceTransaction: (data) => request('/api/finance/transactions', { method: 'POST', body: JSON.stringify(data) }),
    updateFinanceTransaction: (id, data) => request(`/api/finance/transactions/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteFinanceTransaction: (id) => request(`/api/finance/transactions/${id}`, { method: 'DELETE' }),

    // 20. Committee Meeting Records
    getMeetings: () => request('/api/meetings'),
    createMeeting: (data) => request('/api/meetings', { method: 'POST', body: JSON.stringify(data) }),
    updateMeeting: (id, data) => request(`/api/meetings/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteMeeting: (id) => request(`/api/meetings/${id}`, { method: 'DELETE' }),

    // 21. Dynamic One-Time Admission Fees & Membership Plans
    getAdmissionFees: (includeInactive = false) => request('/api/admission-fees' + (includeInactive ? '?include_inactive=1' : '')),
    updateAdmissionFees: (data) => request('/api/admission-fees', { method: 'PUT', body: JSON.stringify(data) }),
    getMembershipPlans: (includeInactive = false) => request('/api/membership-plans' + (includeInactive ? '?include_inactive=1' : '')),
    getMembershipPriceHistory: () => request('/api/membership-plans/history'),
    createMembershipPlan: (data) => request('/api/membership-plans', { method: 'POST', body: JSON.stringify(data) }),
    updateMembershipPlan: (id, data) => request(`/api/membership-plans/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteMembershipPlan: (id) => request(`/api/membership-plans/${id}`, { method: 'DELETE' }),

    // 22. Identity Verification Document Types (strictly separate from fee/pricing data)
    getIdentityDocuments: (includeInactive = false) => request('/api/identity-documents' + (includeInactive ? '?include_inactive=1' : '')),
    createIdentityDocument: (data) => request('/api/identity-documents', { method: 'POST', body: JSON.stringify(data) }),
    updateIdentityDocument: (id, data) => request(`/api/identity-documents/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
    deleteIdentityDocument: (id) => request(`/api/identity-documents/${id}`, { method: 'DELETE' }),

    // 23. Firebase Web App Configuration
    getFirebaseConfig: async () => {
      try {
        const res = await request('/api/firebase-config');
        if (res && res.config) return res.config;
      } catch (e) {}
      return (typeof window !== 'undefined' && window.getActiveFirebaseConfig) ? window.getActiveFirebaseConfig() : null;
    },
    saveFirebaseConfig: async (config) => {
      if (typeof window !== 'undefined' && window.saveFirebaseWebConfig) {
        await window.saveFirebaseWebConfig(config);
      }
      try {
        await request('/api/firebase-config', {
          method: 'POST',
          body: JSON.stringify({ config })
        });
      } catch (e) {
        console.info("Saved Firebase configuration locally (backend sync optional):", e.message);
      }
      return { success: true, config };
    }
  };

}));
