from dreadseal.core.authz import evaluate_authorization
from dreadseal.core.models import AuthzContext, SafetyTier, Scope


def make_context(**overrides):
    base = dict(
        scope=Scope(
            engagement_id="ENG-1",
            domains=("lab.example.internal",),
            ips=("192.0.2.10",),
            cidrs=("192.0.2.0/24",),
        ),
        i_have_authorization=True,
        engagement_id="ENG-1",
        profile="recon-readonly",
        allow_credentialed_read=False,
        enable_active=False,
        dry_run=True,
    )
    base.update(overrides)
    return AuthzContext(**base)


def test_authz_denies_by_default_missing_confirmation():
    ctx = make_context(i_have_authorization=False)
    result = evaluate_authorization(ctx, SafetyTier.READ_ONLY, target="192.0.2.10")
    assert not result.ok
    assert "authorization" in result.reason


def test_authz_denies_missing_or_mismatched_engagement():
    missing = make_context(engagement_id="")
    bad = make_context(engagement_id="ENG-OTHER")
    assert not evaluate_authorization(missing, SafetyTier.READ_ONLY, target="192.0.2.10").ok
    assert not evaluate_authorization(bad, SafetyTier.READ_ONLY, target="192.0.2.10").ok


def test_authz_denies_out_of_scope_target():
    ctx = make_context()
    result = evaluate_authorization(ctx, SafetyTier.READ_ONLY, target="198.51.100.8")
    assert not result.ok
    assert "scope" in result.reason.lower()


def test_authz_allows_read_only_when_scoped_and_confirmed():
    ctx = make_context()
    result = evaluate_authorization(ctx, SafetyTier.READ_ONLY, target="192.0.2.10")
    assert result.ok


def test_authz_denies_credentialed_read_without_profile_and_flag():
    ctx = make_context(allow_credentialed_read=False)
    no_profile = evaluate_authorization(
        ctx,
        SafetyTier.CREDENTIALED_READ,
        target="192.0.2.10",
        profile_allows_credentialed_read=False,
    )
    assert not no_profile.ok

    no_flag = evaluate_authorization(
        ctx,
        SafetyTier.CREDENTIALED_READ,
        target="192.0.2.10",
        profile_allows_credentialed_read=True,
    )
    assert not no_flag.ok


def test_authz_allows_credentialed_read_only_with_explicit_gates():
    ctx = make_context(allow_credentialed_read=True)
    result = evaluate_authorization(
        ctx,
        SafetyTier.CREDENTIALED_READ,
        target="192.0.2.10",
        profile_allows_credentialed_read=True,
    )
    assert result.ok


def test_authz_denies_active_without_profile_and_flag():
    ctx = make_context(enable_active=False)
    no_profile = evaluate_authorization(
        ctx,
        SafetyTier.ACTIVE,
        target="192.0.2.10",
        profile_allows_active=False,
    )
    assert not no_profile.ok

    no_flag = evaluate_authorization(
        ctx,
        SafetyTier.ACTIVE,
        target="192.0.2.10",
        profile_allows_active=True,
    )
    assert not no_flag.ok


def test_authz_allows_active_only_with_explicit_gates():
    ctx = make_context(enable_active=True)
    result = evaluate_authorization(
        ctx,
        SafetyTier.ACTIVE,
        target="192.0.2.10",
        profile_allows_active=True,
    )
    assert result.ok
