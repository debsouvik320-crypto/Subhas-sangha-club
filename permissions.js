/**
 * Subhas Sangha Club — Centralized Role-Based Access Control (RBAC) Matrix
 * Single Source of Truth for both Node.js backend and browser Admin Panel.
 * Deny-by-default: any unknown role, missing permission, or unmapped section is DENIED.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ClubRBAC = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var ROLES = [
    'Super Admin',
    'Admin',
    'Content Manager',
    'Finance Admin',
    'Committee Admin',
    'Auditor',
    'Editor'
  ];

  var ALL_PERMISSIONS = [
    'dashboard.view',
    'admin_users.manage',
    'invitations.manage',
    'roles.assign',
    'members.read',
    'members.write',
    'members.delete',
    'members.export',
    'admissions.read',
    'admissions.write',
    'pricing.read',
    'pricing.manage',
    'committee.read',
    'committee.write',
    'meetings.read',
    'meetings.write',
    'activities.read',
    'activities.write',
    'activities.draft',
    'activities.publish',
    'activities.delete',
    'blood_camps.read',
    'blood_camps.write',
    'blood_camps.delete',
    'blood_donors.read',
    'donations.read',
    'donations.write',
    'donations.export',
    'finance_ledger.read',
    'finance_ledger.write',
    'finance_ledger.export',
    'finance.reports',
    'notices.read',
    'notices.write',
    'notices.draft',
    'notices.publish',
    'notices.delete',
    'events.read',
    'events.write',
    'events.draft',
    'events.publish',
    'events.delete',
    'gallery.read',
    'gallery.write',
    'gallery.draft',
    'gallery.publish',
    'gallery.delete',
    'videos.read',
    'videos.write',
    'videos.draft',
    'videos.publish',
    'videos.delete',
    'durga_puja.read',
    'durga_puja.write',
    'durga_puja.draft',
    'durga_puja.publish',
    'durga_puja.delete',
    'whatsapp.manage',
    'whatsapp.settings',
    'messages.read',
    'messages.write',
    'website.manage',
    'club_info.manage',
    'branding.manage',
    'payment_settings.manage',
    'uploads.write',
    'audit.read',
    'audit.export',
    'backup.manage',
    'firebase.manage'
  ];

  var ROLE_PERMISSIONS = {
    'Super Admin': ['*'],

    'Admin': [
      'dashboard.view',
      'members.read', 'members.write', 'members.export',
      'admissions.read', 'admissions.write',
      'pricing.read', 'pricing.manage',
      'committee.read', 'committee.write',
      'meetings.read',
      'activities.read', 'activities.write', 'activities.publish', 'activities.delete',
      'blood_camps.read', 'blood_camps.write', 'blood_camps.delete',
      'blood_donors.read',
      'notices.read', 'notices.write', 'notices.publish', 'notices.delete',
      'events.read', 'events.write', 'events.publish', 'events.delete',
      'gallery.read', 'gallery.write', 'gallery.publish', 'gallery.delete',
      'videos.read', 'videos.write', 'videos.publish', 'videos.delete',
      'durga_puja.read', 'durga_puja.write', 'durga_puja.publish', 'durga_puja.delete',
      'whatsapp.manage',
      'messages.read', 'messages.write',
      'club_info.manage',
      'payment_settings.manage',
      'uploads.write'
    ],

    'Content Manager': [
      'dashboard.view',
      'website.manage',
      'activities.read', 'activities.write', 'activities.publish', 'activities.delete',
      'blood_camps.read', 'blood_camps.write',
      'notices.read', 'notices.write', 'notices.publish', 'notices.delete',
      'events.read', 'events.write', 'events.publish', 'events.delete',
      'gallery.read', 'gallery.write', 'gallery.publish', 'gallery.delete',
      'videos.read', 'videos.write', 'videos.publish', 'videos.delete',
      'durga_puja.read', 'durga_puja.write', 'durga_puja.publish',
      'uploads.write'
    ],

    'Finance Admin': [
      'dashboard.view',
      'donations.read', 'donations.write', 'donations.export',
      'pricing.read',
      'finance_ledger.read', 'finance_ledger.write', 'finance_ledger.export',
      'finance.reports'
    ],

    'Committee Admin': [
      'dashboard.view',
      'committee.read', 'committee.write',
      'members.read', 'members.write', 'members.export',
      'admissions.read',
      'meetings.read', 'meetings.write',
      'activities.read', 'activities.write', 'activities.publish'
    ],

    'Auditor': [
      'dashboard.view',
      'donations.read', 'donations.export',
      'pricing.read',
      'finance_ledger.read', 'finance_ledger.export',
      'finance.reports',
      'audit.read'
    ],

    'Editor': [
      'dashboard.view',
      'events.read', 'events.draft',
      'notices.read', 'notices.draft',
      'gallery.read', 'gallery.draft',
      'activities.read', 'activities.draft',
      'videos.read', 'videos.draft',
      'durga_puja.read', 'durga_puja.draft',
      'uploads.write'
    ]
  };

  var ROLE_DESCRIPTIONS = {
    'Super Admin': 'Full unrestricted control over all modules, administrators, roles, invitations, finance, settings, audit logs, and backups.',
    'Admin': 'Manages members, events, social activities, notices, gallery, committee, admissions, and messages. No access to finance or admin management.',
    'Content Manager': 'Manages website content, events, gallery, videos, notices, Durga Puja, and social activities. No access to members, finance, or admin management.',
    'Finance Admin': 'Manages donations, income & expenses, transaction records, and financial reports. No access to website settings or admin management.',
    'Committee Admin': 'Manages committee records, member information, meeting records, and committee activities. No access to finance or Super Admin settings.',
    'Auditor': 'Read-only access to authorized financial records, donation history, income/expense reports, and activity logs. Cannot create, edit, or delete.',
    'Editor': 'Creates and edits content drafts, event descriptions, notices, and gallery captions. Cannot publish without authorized approval.'
  };

  // Maps every Admin Panel section ID to the required permission(s) (ANY-of list)
  var SECTION_PERMISSIONS = {
    'sec-overview': ['dashboard.view'],
    'sec-committee': ['committee.read'],
    'sec-meetings': ['meetings.read'],
    'sec-members': ['members.read'],
    'sec-activities': ['activities.read'],
    'sec-blood-camp': ['blood_camps.read'],
    'sec-donations': ['donations.read'],
    'sec-finance': ['finance_ledger.read', 'finance.reports'],
    'sec-notices': ['notices.read'],
    'sec-whatsapp': ['whatsapp.manage'],
    'sec-gallery': ['gallery.read'],
    'sec-videos': ['videos.read'],
    'sec-events': ['events.read'],
    'sec-durga-puja': ['durga_puja.read'],
    'sec-admissions': ['admissions.read'],
    'sec-pricing': ['pricing.read', 'pricing.manage'],
    'sec-messages': ['messages.read'],
    'sec-admin-users': ['admin_users.manage'],
    'sec-invitations': ['invitations.manage'],
    'sec-website': ['website.manage'],
    'sec-club-info': ['club_info.manage'],
    'sec-payment-settings': ['payment_settings.manage'],
    'sec-branding': ['branding.manage'],
    'sec-audit-logs': ['audit.read'],
    'sec-backup': ['backup.manage']
  };

  function hasPermission(role, permission) {
    if (!role || !permission) return false;
    var perms = ROLE_PERMISSIONS[role];
    if (!perms) return false; // Deny by default
    if (perms.indexOf('*') !== -1) return true;
    return perms.indexOf(permission) !== -1;
  }

  function hasAnyPermission(role, permList) {
    if (!role || !permList || !permList.length) return false;
    for (var i = 0; i < permList.length; i++) {
      if (hasPermission(role, permList[i])) return true;
    }
    return false;
  }

  function getPermissionsForRole(role) {
    var perms = ROLE_PERMISSIONS[role];
    if (!perms) return [];
    if (perms.indexOf('*') !== -1) return ALL_PERMISSIONS.slice();
    return perms.slice();
  }

  function canAccessSection(role, sectionId) {
    var required = SECTION_PERMISSIONS[sectionId];
    if (!required) return false; // Deny by default
    return hasAnyPermission(role, required);
  }

  function isValidRole(role) {
    return ROLES.indexOf(role) !== -1;
  }

  function getAssignableRoles(actorRole) {
    // Only Super Admin can assign roles (including Super Admin)
    if (actorRole === 'Super Admin') return ROLES.slice();
    return [];
  }

  return {
    ROLES: ROLES,
    ALL_PERMISSIONS: ALL_PERMISSIONS,
    ROLE_PERMISSIONS: ROLE_PERMISSIONS,
    ROLE_DESCRIPTIONS: ROLE_DESCRIPTIONS,
    SECTION_PERMISSIONS: SECTION_PERMISSIONS,
    hasPermission: hasPermission,
    hasAnyPermission: hasAnyPermission,
    getPermissionsForRole: getPermissionsForRole,
    canAccessSection: canAccessSection,
    isValidRole: isValidRole,
    getAssignableRoles: getAssignableRoles
  };
}));
