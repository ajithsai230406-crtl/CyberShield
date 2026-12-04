// CyberShield Community Threat Cache and Terms Acceptance Service

import 'dart:convert';
import 'package:shared_preferences/shared_preferences.dart';

/// Singleton service for local community threat caching, whitelist management, and terms tracking.
class CommunityCacheService {
  static final CommunityCacheService instance = CommunityCacheService._();
  CommunityCacheService._();

  static const String _prefKeyCache = 'cs_community_threat_cache_v1';
  static const String _prefKeyLastSync = 'cs_community_last_sync_v1';
  static const String _prefKeyTermsVersion = 'cs_terms_accepted_version_v1';
  static const String _prefKeyTermsTimestamp = 'cs_terms_accepted_timestamp_v1';
  static const String _prefKeyWhitelist = 'flutter.cybershield_whitelist_numbers';
  static const String _prefKeyAutoBlock = 'flutter.cybershield_auto_block_enabled';

  /// Returns true if the user has accepted the specified terms version.
  Future<bool> isTermsAccepted({required String requiredVersion}) async {
    final prefs = await SharedPreferences.getInstance();
    final accepted = prefs.getString(_prefKeyTermsVersion) ?? '';
    return accepted == requiredVersion;
  }

  /// Persist terms acceptance for the specified version.
  Future<void> acceptTerms({required String version}) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_prefKeyTermsVersion, version);
    await prefs.setString(_prefKeyTermsTimestamp, DateTime.now().toIso8601String());
  }

  /// Returns the timestamp when terms were accepted.
  Future<String?> getTermsAcceptedTimestamp() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_prefKeyTermsTimestamp);
  }

  /// Returns true if phone is a confirmed community threat, false if verified safe, null if un-cached.
  Future<bool?> checkPhone(String phone) async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_prefKeyCache);
    if (raw == null) return null;
    try {
      final cache = jsonDecode(raw) as Map<String, dynamic>;
      for (final variant in _phoneVariants(phone)) {
        if (cache.containsKey(variant) && cache[variant] != null) {
          return cache[variant] as bool;
        }
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  /// Cache a phone number's confirmed threat status across normalized phone variants.
  Future<void> cachePhone(String phone, bool isConfirmed) async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_prefKeyCache);
    final cache = raw != null
        ? (jsonDecode(raw) as Map<String, dynamic>)
        : <String, dynamic>{};
    for (final variant in _phoneVariants(phone)) {
      cache[variant] = isConfirmed;
    }
    await prefs.setString(_prefKeyCache, jsonEncode(cache));
  }

  List<String> _phoneVariants(String phone) {
    final norm = _normalizePhone(phone);
    final digits = phone.replaceAll(RegExp(r'\D'), '');
    final variants = <String>{norm};
    if (digits.isNotEmpty) {
      variants.add(digits);
      variants.add('+$digits');
      if (digits.length >= 10) {
        final last10 = digits.substring(digits.length - 10);
        variants.add(last10);
        variants.add('0$last10');
        variants.add('91$last10');
        variants.add('+91$last10');
      }
    }
    return variants.where((e) => e.isNotEmpty).toList();
  }

  /// Bulk-synchronize confirmed threats from threat-updates feed.
  Future<void> syncFromUpdates(List<Map<String, dynamic>> updates) async {
    if (updates.isEmpty) return;
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_prefKeyCache);
    final cache = raw != null
        ? (jsonDecode(raw) as Map<String, dynamic>)
        : <String, dynamic>{};
    for (final u in updates) {
      final cat = u['category']?.toString() ?? '';
      final tgt = u['target']?.toString() ?? u['target_display']?.toString() ?? '';
      if ((cat == 'phone' || cat == 'sms') && tgt.isNotEmpty) {
        cache[_normalizePhone(tgt)] = true;
      }
    }
    await prefs.setString(_prefKeyCache, jsonEncode(cache));
    await setLastSyncTime(DateTime.now().toIso8601String());
  }

  /// Returns the ISO timestamp of the last successful synchronization.
  Future<String?> getLastSyncTime() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_prefKeyLastSync);
  }

  /// Persist the last sync timestamp.
  Future<void> setLastSyncTime(String isoTime) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_prefKeyLastSync, isoTime);
  }

  // --- Whitelist Management ---

  /// Retrieve the list of user-whitelisted phone numbers.
  Future<List<String>> getWhitelist() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_prefKeyWhitelist);
    if (raw == null) return [];
    try {
      final list = jsonDecode(raw) as List;
      return list.map((e) => e.toString()).toList();
    } catch (_) {
      return [];
    }
  }

  /// Add a phone number to the whitelist.
  Future<void> addToWhitelist(String phone) async {
    final current = await getWhitelist();
    final norm = _normalizePhone(phone);
    if (!current.contains(norm)) {
      current.add(norm);
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(_prefKeyWhitelist, jsonEncode(current));
    }
  }

  /// Remove a phone number from the whitelist.
  Future<void> removeFromWhitelist(String phone) async {
    final current = await getWhitelist();
    final norm = _normalizePhone(phone);
    current.remove(norm);
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_prefKeyWhitelist, jsonEncode(current));
  }

  // --- Auto-Block Toggle ---

  /// Check whether automatic spam call blocking is enabled.
  Future<bool> isAutoBlockEnabled() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_prefKeyAutoBlock) ?? false;
  }

  /// Set automatic spam call blocking state.
  Future<void> setAutoBlockEnabled(bool enabled) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_prefKeyAutoBlock, enabled);
  }

  String _normalizePhone(String phone) =>
      phone.replaceAll(RegExp(r'[\s\-\(\)\.]+'), '');
}
