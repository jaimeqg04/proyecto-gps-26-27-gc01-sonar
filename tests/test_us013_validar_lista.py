"""Pruebas unitarias para US-013: Validar acceso por lista de invitados."""
from datetime import datetime, time, timezone

from nightshift.rrpp import BoundaryPolicy, GuestAccessStatus, RRPPService, RRPPTimeWindow


def test_validate_guest_list_qr_in_window_out_of_time_and_duplicate() -> None:
    service = RRPPService()
    windows = [RRPPTimeWindow("Antes 01:30", time(1, 30), 0.0, "Gratis")]
    gl = service.create_guest_list("RRPP", "RRPP-SYN-01", "EVT-01", windows, 12.0).guest_list
    assert gl is not None

    reg1 = service.register_in_guest_list(gl.token, "SYN-USR-201", "2026-12-05").registration
    reg2 = service.register_in_guest_list(gl.token, "SYN-USR-202", "2026-12-05").registration
    assert reg1 is not None
    assert reg2 is not None

    # 00:15 UTC == 01:15 Europe/Madrid (dentro de tramo)
    early = service.validate_guest_list_qr(
        reg1.qr_code, datetime(2026, 12, 5, 0, 15, tzinfo=timezone.utc)
    )
    assert early.status == GuestAccessStatus.VALID_IN_WINDOW
    assert early.applied_price == 0.0

    dup = service.validate_guest_list_qr(
        reg1.qr_code, datetime(2026, 12, 5, 0, 20, tzinfo=timezone.utc)
    )
    assert dup.status == GuestAccessStatus.ALREADY_USED
    assert dup.admitted is False

    # 01:00 UTC == 02:00 Europe/Madrid (fuera de hora)
    late = service.validate_guest_list_qr(
        reg2.qr_code, datetime(2026, 12, 5, 1, 0, tzinfo=timezone.utc)
    )
    assert late.status == GuestAccessStatus.OUT_OF_TIME
    assert late.applied_price == 12.0


def test_exact_cutoff_requires_explicit_boundary_policy() -> None:
    service = RRPPService()
    windows = [RRPPTimeWindow("Antes 01:30", time(1, 30), 0.0, "Gratis")]
    gl = service.create_guest_list("RRPP", "RRPP-SYN-01", "EVT-01", windows, 12.0).guest_list
    assert gl is not None
    reg = service.register_in_guest_list(gl.token, "SYN-USR-203", "2026-12-05").registration
    assert reg is not None

    # 00:30 UTC == 01:30 Europe/Madrid
    exact = datetime(2026, 12, 5, 0, 30, tzinfo=timezone.utc)
    unconfirmed = service.validate_guest_list_qr(reg.qr_code, exact, boundary_policy=None)
    assert unconfirmed.status == GuestAccessStatus.UNCONFIRMED_CONFIG

    inclusive = service.validate_guest_list_qr(
        reg.qr_code, exact, boundary_policy=BoundaryPolicy.INCLUSIVE
    )
    assert inclusive.status == GuestAccessStatus.VALID_IN_WINDOW
