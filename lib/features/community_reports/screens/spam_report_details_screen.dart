// CyberShield Spam / Fraud Report Details Screen
// Deep-link destination for interactive notifications and threat inspection

import 'package:flutter/material.dart';
import 'package:cybershield/core/theme/app_theme.dart';
import 'package:cybershield/core/widgets/cyber_card.dart';
import 'package:cybershield/core/widgets/cyber_badge.dart';
import 'package:cybershield/core/widgets/cyber_loading_state.dart';
import 'package:cybershield/core/widgets/cyber_error_state.dart';
import 'package:cybershield/core/widgets/cyber_empty_state.dart';
import 'package:cybershield/core/services/api_service.dart';
import 'package:cybershield/core/services/community_cache_service.dart';
import 'package:cybershield/core/models/community_report.dart';
import 'package:cybershield/core/widgets/report_as_threat_sheet.dart';

class SpamReportDetailsScreen extends StatefulWidget {
  final String? reportId;
  final String? phoneNumber;
  final String? category;
  final String? target;

  const SpamReportDetailsScreen({
    super.key,
    this.reportId,
    this.phoneNumber,
    this.category,
    this.target,
  });

  @override
  State<SpamReportDetailsScreen> createState() => _SpamReportDetailsScreenState();
}

class _SpamReportDetailsScreenState extends State<SpamReportDetailsScreen> {
  bool _isLoading = true;
  String? _error;
  CommunityReputation? _reputation;
  String? _resolvedCategory;
  String? _resolvedTarget;
  bool _isWhitelisted = false;

  @override
  void initState() {
    super.initState();
    _loadReputation();
  }

  Future<void> _loadReputation() async {
    setState(() {
      _isLoading = true;
      _error = null;
    });

    try {
      CommunityReputation? rep;
      final phone = widget.phoneNumber ?? (widget.category == 'phone' ? widget.target : null);

      if (phone != null && phone.isNotEmpty) {
        _resolvedCategory = 'phone';
        _resolvedTarget = phone;
        rep = await ApiService.checkPhoneReputation(phone);
        final whitelist = await CommunityCacheService.instance.getWhitelist();
        final norm = phone.replaceAll(RegExp(r'[\s\-\(\)\.]+'), '');
        _isWhitelisted = whitelist.contains(norm);
      } else if (widget.category != null && widget.target != null) {
        _resolvedCategory = widget.category;
        _resolvedTarget = widget.target;
        rep = await ApiService.getCommunityReputation(
          category: widget.category!,
          target: widget.target!,
        );
      } else if (widget.reportId != null) {
        // Look up by report ID
        final report = await ApiService.getCommunityReports(search: widget.reportId);
        if (report.isNotEmpty) {
          final match = report.first;
          _resolvedCategory = match.category;
          _resolvedTarget = match.target;
          rep = match.reputation ??
              await ApiService.getCommunityReputation(
                category: match.category,
                target: match.target,
              );
        }
      }

      setState(() {
        _reputation = rep;
        _isLoading = false;
        if (rep == null && _resolvedTarget == null) {
          _error = 'No threat identifier provided for inspection.';
        }
      });
    } catch (e) {
      setState(() {
        _error = 'Failed to load threat details: $e';
        _isLoading = false;
      });
    }
  }

  Color _scoreColor(int score) {
    if (score >= 70) return AppColors.danger;
    if (score >= 40) return AppColors.warning;
    return const Color(0xFF32D74B);
  }

  String _scoreLabel(int score) {
    if (score >= 70) return 'HIGH RISK';
    if (score >= 40) return 'MEDIUM RISK';
    return 'LOW RISK';
  }

  Future<void> _toggleWhitelist() async {
    if (_resolvedTarget == null) return;
    if (_isWhitelisted) {
      await CommunityCacheService.instance.removeFromWhitelist(_resolvedTarget!);
      setState(() => _isWhitelisted = false);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Removed from trusted contacts whitelist.')),
        );
      }
    } else {
      await CommunityCacheService.instance.addToWhitelist(_resolvedTarget!);
      setState(() => _isWhitelisted = true);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Added to trusted whitelist. CyberShield will never block this number.'),
            backgroundColor: Color(0xFF32D74B),
          ),
        );
      }
    }
  }

  Future<void> _showDisputeDialog() async {
    final controller = TextEditingController();
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: AppColors.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: AppColors.cardBorder),
        ),
        title: const Row(
          children: [
            Icon(Icons.gavel_rounded, color: AppColors.warning, size: 20),
            SizedBox(width: 8),
            Text('Dispute False Positive',
                style: TextStyle(color: AppColors.textPrimary, fontSize: 16)),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'If this number or link is legitimate, please explain why the report is incorrect:',
              style: TextStyle(color: AppColors.textSecondary, fontSize: 12),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: controller,
              maxLength: 500,
              maxLines: 3,
              decoration: InputDecoration(
                hintText: 'e.g. This is an official customer service line...',
                hintStyle: const TextStyle(color: AppColors.textMuted, fontSize: 12),
                border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
                counterStyle: const TextStyle(color: AppColors.textMuted),
              ),
              style: const TextStyle(color: AppColors.textPrimary),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(
              backgroundColor: AppColors.warning,
              foregroundColor: Colors.black,
            ),
            onPressed: () => Navigator.pop(ctx, controller.text.trim()),
            child: const Text('Submit Dispute', style: TextStyle(fontWeight: FontWeight.w700)),
          ),
        ],
      ),
    );

    if (result != null && result.isNotEmpty && _resolvedTarget != null) {
      final reportId = widget.reportId ?? '${_resolvedCategory}_$_resolvedTarget';
      final res = await ApiService.disputeCommunityReport(reportId, result);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
          content: Text(res['success'] == true
              ? 'Dispute submitted. Our analysts will review this report.'
              : res['error']?.toString() ?? 'Failed to submit dispute.'),
          backgroundColor:
              res['success'] == true ? const Color(0xFF32D74B) : AppColors.danger,
        ));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Threat Intelligence Report'),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back_rounded),
          onPressed: () => Navigator.pop(context),
        ),
      ),
      body: _isLoading
          ? const CyberLoadingState(
              title: 'Querying Community Intel...',
              subtitle: 'Checking phone reputation against decentralized threat database',
            )
          : _error != null
              ? CyberErrorState(message: _error!, onRetry: _loadReputation)
              : _reputation == null
                  ? const CyberEmptyState(
                      icon: Icons.check_circle_outline_rounded,
                      title: 'No Threat Record',
                      description: 'No community threat data recorded for this target.',
                    )
                  : _buildReputationView(),
    );
  }

  Widget _buildReputationView() {
    final rep = _reputation!;
    final scoreColor = _scoreColor(rep.suspicionScore);

    return SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(18, 16, 18, 80),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Target header card
          CyberShieldCard(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      decoration: BoxDecoration(
                        color: AppColors.primary.withValues(alpha: 0.15),
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: Text(
                        (_resolvedCategory ?? rep.category).toUpperCase(),
                        style: const TextStyle(
                          color: AppColors.primary,
                          fontSize: 10,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    if (_isWhitelisted)
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                        decoration: BoxDecoration(
                          color: const Color(0xFF32D74B).withValues(alpha: 0.15),
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: const Color(0xFF32D74B).withValues(alpha: 0.4)),
                        ),
                        child: const Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(Icons.check_circle_rounded, color: Color(0xFF32D74B), size: 12),
                            SizedBox(width: 4),
                            Text('TRUSTED WHITELIST',
                                style: TextStyle(color: Color(0xFF32D74B), fontSize: 9.5, fontWeight: FontWeight.w700)),
                          ],
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                SelectableText(
                  _resolvedTarget ?? rep.target,
                  style: const TextStyle(
                    color: AppColors.textPrimary,
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Score banner
          CyberShieldCard(
            borderColor: scoreColor.withValues(alpha: 0.4),
            padding: const EdgeInsets.all(16),
            child: Row(
              children: [
                Container(
                  width: 64,
                  height: 64,
                  decoration: BoxDecoration(
                    color: scoreColor.withValues(alpha: 0.15),
                    shape: BoxShape.circle,
                    border: Border.all(color: scoreColor.withValues(alpha: 0.5), width: 2),
                  ),
                  child: Center(
                    child: Text(
                      '${rep.suspicionScore}',
                      style: TextStyle(
                        color: scoreColor,
                        fontSize: 22,
                        fontWeight: FontWeight.w900,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        _scoreLabel(rep.suspicionScore),
                        style: TextStyle(
                          color: scoreColor,
                          fontSize: 15,
                          fontWeight: FontWeight.w800,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        rep.classification,
                        style: const TextStyle(color: AppColors.textSecondary, fontSize: 12),
                      ),
                      const SizedBox(height: 6),
                      CyberBadge(
                        label: rep.isVerifiedThreat ? 'VERIFIED THREAT' : rep.confidence.toUpperCase(),
                        type: rep.isVerifiedThreat
                            ? BadgeType.danger
                            : rep.suspicionScore >= 70
                                ? BadgeType.warning
                                : BadgeType.neutral,
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Macro Stats Card
          CyberShieldCard(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Community Consensus Metrics',
                  style: TextStyle(
                    color: AppColors.textPrimary,
                    fontWeight: FontWeight.w700,
                    fontSize: 13,
                  ),
                ),
                const SizedBox(height: 14),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceAround,
                  children: [
                    _statItem('${rep.totalReports}', 'Reports', Icons.flag_rounded),
                    _statItem('${rep.distinctReporters}', 'Reporters', Icons.people_rounded),
                    _statItem(rep.confidence, 'Confidence', Icons.bar_chart_rounded),
                  ],
                ),
                if (rep.lastReportedAt != null) ...[
                  const SizedBox(height: 12),
                  Text(
                    'Last reported: ${rep.lastReportedAt}',
                    style: const TextStyle(color: AppColors.textMuted, fontSize: 11),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 14),

          // Evidence Tags
          if (rep.evidenceTags.isNotEmpty) ...[
            const Text(
              'Evidence & Patterns',
              style: TextStyle(
                color: AppColors.textPrimary,
                fontWeight: FontWeight.w700,
                fontSize: 13,
              ),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: rep.evidenceTags.map((t) => Chip(
                label: Text(
                  '${t.tag.replaceAll('_', ' ')} (${t.count})',
                  style: const TextStyle(color: AppColors.textPrimary, fontSize: 11),
                ),
                backgroundColor: AppColors.surfaceLight,
                side: const BorderSide(color: AppColors.cardBorder),
                padding: const EdgeInsets.symmetric(horizontal: 4),
              )).toList(),
            ),
            const SizedBox(height: 14),
          ],

          // Disclaimer
          CyberShieldCard(
            borderColor: AppColors.warning.withValues(alpha: 0.3),
            padding: const EdgeInsets.all(12),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Icon(Icons.info_outline_rounded, color: AppColors.warning, size: 16),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    rep.disclaimer,
                    style: const TextStyle(color: AppColors.textMuted, fontSize: 11, height: 1.4),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Action Buttons
          Row(
            children: [
              Expanded(
                child: ElevatedButton.icon(
                  icon: const Icon(Icons.flag_rounded, size: 18),
                  label: const Text('Report as Threat'),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: AppColors.danger,
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                  ),
                  onPressed: () {
                    if (_resolvedCategory != null && _resolvedTarget != null) {
                      ReportAsThreatSheet.show(
                        context,
                        category: _resolvedCategory!,
                        target: _resolvedTarget!,
                        suggestedTitle: 'Threat Report for $_resolvedTarget',
                      );
                    }
                  },
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: OutlinedButton.icon(
                  icon: const Icon(Icons.gavel_rounded, size: 18),
                  label: const Text('Dispute'),
                  style: OutlinedButton.styleFrom(
                    foregroundColor: AppColors.warning,
                    side: BorderSide(color: AppColors.warning.withValues(alpha: 0.6)),
                    padding: const EdgeInsets.symmetric(vertical: 12),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                  ),
                  onPressed: _showDisputeDialog,
                ),
              ),
            ],
          ),
          if (_resolvedCategory == 'phone') ...[
            const SizedBox(height: 10),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                icon: Icon(
                  _isWhitelisted ? Icons.person_remove_rounded : Icons.person_add_rounded,
                  size: 18,
                  color: _isWhitelisted ? AppColors.danger : const Color(0xFF32D74B),
                ),
                label: Text(
                  _isWhitelisted ? 'Remove from Trusted Whitelist' : 'Add to Trusted Contacts Whitelist',
                  style: TextStyle(
                    color: _isWhitelisted ? AppColors.danger : const Color(0xFF32D74B),
                    fontWeight: FontWeight.w600,
                  ),
                ),
                style: OutlinedButton.styleFrom(
                  side: BorderSide(
                    color: (_isWhitelisted ? AppColors.danger : const Color(0xFF32D74B))
                        .withValues(alpha: 0.5),
                  ),
                  padding: const EdgeInsets.symmetric(vertical: 12),
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                ),
                onPressed: _toggleWhitelist,
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _statItem(String value, String label, IconData icon) {
    return Column(
      children: [
        Icon(icon, color: AppColors.primary, size: 20),
        const SizedBox(height: 4),
        Text(
          value,
          style: const TextStyle(
            color: AppColors.textPrimary,
            fontWeight: FontWeight.w700,
            fontSize: 14,
          ),
        ),
        Text(label, style: const TextStyle(color: AppColors.textMuted, fontSize: 10)),
      ],
    );
  }
}
