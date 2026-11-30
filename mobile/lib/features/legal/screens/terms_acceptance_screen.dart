// CyberShield First-Login Terms & Privacy Acceptance Screen
// Requires explicit user informed consent before entering the main application

import 'package:flutter/material.dart';
import 'package:cybershield/core/theme/app_theme.dart';
import 'package:cybershield/core/widgets/cyber_card.dart';
import 'package:cybershield/core/services/community_cache_service.dart';
import 'package:cybershield/core/navigation/app_router.dart';
import 'package:cybershield/core/widgets/main_navigation_scaffold.dart';

class TermsAcceptanceScreen extends StatefulWidget {
  static const String currentTermsVersion = '1.0';

  const TermsAcceptanceScreen({super.key});

  @override
  State<TermsAcceptanceScreen> createState() => _TermsAcceptanceScreenState();
}

class _TermsAcceptanceScreenState extends State<TermsAcceptanceScreen> {
  final ScrollController _scrollController = ScrollController();
  bool _hasScrolledToBottom = false;
  bool _acceptTerms = false;
  bool _consentCommunity = false;
  bool _isAccepting = false;

  @override
  void initState() {
    super.initState();
    _scrollController.addListener(() {
      final pos = _scrollController.position;
      if (pos.pixels >= pos.maxScrollExtent - 60 && !_hasScrolledToBottom) {
        setState(() => _hasScrolledToBottom = true);
      }
    });
  }

  @override
  void dispose() {
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _acceptAndContinue() async {
    if (!_acceptTerms) return;
    setState(() => _isAccepting = true);
    await CommunityCacheService.instance.acceptTerms(version: TermsAcceptanceScreen.currentTermsVersion);
    if (!mounted) return;
    Navigator.of(context).pushAndRemoveUntil(
      MaterialPageRoute(builder: (_) => const MainNavigationScaffold()),
      (_) => false,
    );
  }

  @override
  Widget build(BuildContext context) {
    final canAccept = _acceptTerms && _hasScrolledToBottom;

    return Scaffold(
      backgroundColor: AppColors.background,
      body: SafeArea(
        child: Column(
          children: [
            // Top branding banner
            Container(
              width: double.infinity,
              padding: const EdgeInsets.fromLTRB(20, 20, 20, 16),
              color: AppColors.surface,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Container(
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: AppColors.primary.withValues(alpha: 0.15),
                          shape: BoxShape.circle,
                          border: Border.all(color: AppColors.primary.withValues(alpha: 0.4)),
                        ),
                        child: const Icon(Icons.shield_rounded, color: AppColors.primary, size: 26),
                      ),
                      const SizedBox(width: 12),
                      const Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'CyberShield',
                            style: TextStyle(
                              color: AppColors.textPrimary,
                              fontSize: 20,
                              fontWeight: FontWeight.w900,
                            ),
                          ),
                          Text(
                            'Terms & Privacy Agreement',
                            style: TextStyle(color: AppColors.textSecondary, fontSize: 13),
                          ),
                        ],
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                  const Text(
                    'Please review and accept our operational boundaries, privacy safeguards, and community intelligence policies to continue.',
                    style: TextStyle(color: AppColors.textMuted, fontSize: 12, height: 1.4),
                  ),
                ],
              ),
            ),

            // Scrollable terms summary
            Expanded(
              child: SingleChildScrollView(
                controller: _scrollController,
                padding: const EdgeInsets.fromLTRB(18, 16, 18, 20),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _buildSection(
                      icon: Icons.gavel_rounded,
                      color: AppColors.warning,
                      title: '1. Terms of Service & Security Disclaimers',
                      content:
                          'CyberShield provides heuristic cybersecurity analysis and real-time threat detection. While we employ advanced AI models and multi-vector scanning, no automated defense guarantees 100% immunity. All threat assessments are advisory recommendations to aid user critical judgment.',
                    ),
                    _buildSection(
                      icon: Icons.privacy_tip_rounded,
                      color: AppColors.primary,
                      title: '2. Privacy Safeguards & Data Minimization',
                      content:
                          'Your privacy is our core engineering priority. CyberShield never stores or transmits raw SMS messages, call audio, or passwords. Threat analyses are processed with immediate redacting of OTPs, credit cards, and banking tokens. Telemetry is anonymized and isolated per authenticated account.',
                    ),
                    _buildSection(
                      icon: Icons.people_rounded,
                      color: const Color(0xFF5E5CE6),
                      title: '3. Community Threat Reporting System',
                      content:
                          'When reporting a scam number, URL, or APK, your user identity is cryptographically hashed with non-reversible SHA-256 salts. Other community members only see crowd reputation scores and pattern tags — never your identity or private message content. You may dispute any report at any time.',
                    ),
                    _buildSection(
                      icon: Icons.phone_rounded,
                      color: const Color(0xFF32D74B),
                      title: '4. Android Permissions & Call Screening',
                      content:
                          'CyberShield requests optional Android permissions (Notification Listener, Call Screening role, and SMS access) solely to detect threats in real time. We do not automatically grant permissions — you can enable or revoke each permission individually in Settings at any time.',
                    ),
                    _buildSection(
                      icon: Icons.block_rounded,
                      color: AppColors.danger,
                      title: '5. Automatic Call Blocking Policy',
                      content:
                          'Automatic call rejection operates only when you explicitly toggle it ON in Settings and grant the Android Call Screening role. Calls are only blocked if verified as high-risk spam or fraudulent by confirmed community reports. Contacts in your trusted whitelist are never blocked.',
                    ),

                    const SizedBox(height: 12),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        TextButton.icon(
                          icon: const Icon(Icons.open_in_new_rounded, size: 16),
                          label: const Text('Read Full Terms'),
                          style: TextButton.styleFrom(foregroundColor: AppColors.primary),
                          onPressed: () => Navigator.pushNamed(context, AppRouter.terms),
                        ),
                        const SizedBox(width: 8),
                        TextButton.icon(
                          icon: const Icon(Icons.open_in_new_rounded, size: 16),
                          label: const Text('Privacy Policy'),
                          style: TextButton.styleFrom(foregroundColor: AppColors.primary),
                          onPressed: () => Navigator.pushNamed(context, AppRouter.privacyPolicy),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),

                    if (!_hasScrolledToBottom)
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: AppColors.warning.withValues(alpha: 0.1),
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: AppColors.warning.withValues(alpha: 0.3)),
                        ),
                        child: const Row(
                          children: [
                            Icon(Icons.arrow_downward_rounded, color: AppColors.warning, size: 16),
                            SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                'Please scroll to the bottom of the agreement to enable acceptance.',
                                style: TextStyle(color: AppColors.warning, fontSize: 12),
                              ),
                            ),
                          ],
                        ),
                      ),

                    const SizedBox(height: 10),
                    CheckboxListTile(
                      value: _acceptTerms,
                      onChanged: (v) => setState(() => _acceptTerms = v ?? false),
                      title: const Text(
                        'I have read, understood, and accept the Terms of Service & Privacy Policy',
                        style: TextStyle(color: AppColors.textPrimary, fontSize: 13, fontWeight: FontWeight.w600),
                      ),
                      activeColor: AppColors.primary,
                      controlAffinity: ListTileControlAffinity.leading,
                    ),
                    CheckboxListTile(
                      value: _consentCommunity,
                      onChanged: (v) => setState(() => _consentCommunity = v ?? false),
                      title: const Text(
                        'I consent to anonymous community spam threat intelligence synchronization (recommended)',
                        style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
                      ),
                      subtitle: const Text(
                        'Only anonymous hashed threat targets are synchronized. No personal data is shared.',
                        style: TextStyle(color: AppColors.textMuted, fontSize: 11),
                      ),
                      activeColor: const Color(0xFF5E5CE6),
                      controlAffinity: ListTileControlAffinity.leading,
                    ),
                    const SizedBox(height: 16),
                  ],
                ),
              ),
            ),

            // Bottom action container
            Container(
              width: double.infinity,
              padding: const EdgeInsets.fromLTRB(18, 12, 18, 16),
              decoration: const BoxDecoration(
                color: AppColors.surface,
                border: Border(top: BorderSide(color: AppColors.cardBorder)),
              ),
              child: ElevatedButton(
                style: ElevatedButton.styleFrom(
                  backgroundColor: canAccept ? AppColors.primary : AppColors.surfaceLight,
                  foregroundColor: canAccept ? Colors.black : AppColors.textMuted,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                ),
                onPressed: (canAccept && !_isAccepting) ? _acceptAndContinue : null,
                child: _isAccepting
                    ? const SizedBox(
                        height: 20,
                        width: 20,
                        child: CircularProgressIndicator(strokeWidth: 2, color: Colors.black),
                      )
                    : Text(
                        canAccept ? 'Accept & Continue to CyberShield' : 'Scroll down & check acceptance to continue',
                        style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14),
                      ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildSection({
    required IconData icon,
    required Color color,
    required String title,
    required String content,
  }) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: CyberShieldCard(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.all(6),
                  decoration: BoxDecoration(
                    color: color.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Icon(icon, color: color, size: 18),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    title,
                    style: const TextStyle(
                      color: AppColors.textPrimary,
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(
              content,
              style: const TextStyle(
                color: AppColors.textSecondary,
                fontSize: 12,
                height: 1.45,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
