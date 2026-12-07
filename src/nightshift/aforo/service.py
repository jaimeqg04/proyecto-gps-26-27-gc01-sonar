"""Servicio de control de accesos y aforo en tiempo real (EP-001)."""
from __future__ import annotations

import hashlib
import hmac
import threading
from datetime import datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from nightshift.aforo.models import (
    AccessHistoryReport,
    DoorEmergencyState,
    EmergencyActionResult,
    ExitRecord,
    ExitResult,
    HourlyAccessBucket,
    OccupancyAlertLevel,
    OccupancySnapshot,
    OfflinePendingScan,
    ScanResult,
    ScanStatus,
    SyntheticTicket,
    UserRole,
)

_FALLBACK_TIMEZONES: dict[str, tzinfo] = {
    "UTC": timezone.utc,
    "Europe/Madrid": timezone(timedelta(hours=1)),
}


def _resolve_timezone(timezone_name: str) -> tzinfo | None:
    """Resuelve la zona horaria IANA con respaldo para entornos Windows sin tzdata."""
    try:
        return ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        return _FALLBACK_TIMEZONES.get(timezone_name)


_DEFAULT_HMAC_KEY = b"nightshift-synthetic-qr-key-v1"


def compute_qr_signature(qr_code: str, event_id: str) -> str:
    """Genera una firma determinista sintetica para verificar integridad del QR."""
    payload = f"{qr_code}:{event_id}".encode("utf-8")
    return hmac.new(_DEFAULT_HMAC_KEY, payload, hashlib.sha256).hexdigest()[:16]


class AforoService:
    """Gestiona la validacion de entradas QR y operaciones de puerta."""

    def __init__(
        self,
        max_capacity: int = 200,
        initial_occupancy: int = 0,
        session_id: str = "SESSION-001",
    ) -> None:
        if max_capacity <= 0:
            raise ValueError("La capacidad maxima configurada debe ser positiva.")
        if initial_occupancy < 0 or initial_occupancy > max_capacity:
            raise ValueError("El aforo inicial debe estar entre 0 y la capacidad maxima.")
        self._lock = threading.Lock()
        self._tickets: dict[str, SyntheticTicket] = {}
        self._validated_qrs: dict[str, datetime] = {}
        self._offline_queue: list[OfflinePendingScan] = []
        self._max_capacity = max_capacity
        self._initial_occupancy = initial_occupancy
        self._session_id = session_id
        self._is_synced = True
        self._confirmed_exits: dict[str, datetime] = {}
        self._emergency_active = False
        self._emergency_updated_at: datetime | None = None
        self._confirmed_devices: tuple[str, ...] = ()
        self._unconfirmed_devices: tuple[str, ...] = ()

    def register_ticket(
        self,
        qr_code: str,
        event_id: str,
        synthetic_holder_id: str,
        signature: str | None = None,
    ) -> SyntheticTicket:
        """Registra una entrada sintetica valida para su escaneo en puerta (US-001)."""
        sig = signature if signature is not None else compute_qr_signature(qr_code, event_id)
        ticket = SyntheticTicket(
            qr_code=qr_code,
            event_id=event_id,
            signature=sig,
            synthetic_holder_id=synthetic_holder_id,
        )
        with self._lock:
            self._tickets[qr_code] = ticket
        return ticket

    def seed_synthetic_tickets(self, count: int = 50, event_id: str = "EVT-SYN-001") -> list[SyntheticTicket]:
        """Genera un lote de entradas sinteticas para pruebas de concurrencia (US-001)."""
        return [
            self.register_ticket(
                qr_code=f"QR-SYN-{idx:04d}",
                event_id=event_id,
                synthetic_holder_id=f"USR-SYN-{idx:04d}",
            )
            for idx in range(1, count + 1)
        ]

    def _current_occupancy_unlocked(self) -> int:
        return max(0, self._initial_occupancy + len(self._validated_qrs) - len(self._confirmed_exits))

    def scan_qr(
        self,
        qr_code: str,
        device_id: str = "DOOR-01",
        is_online: bool = True,
        scanned_at: datetime | None = None,
    ) -> ScanResult:
        """Valida un codigo QR en puerta evitando duplicados y falsificaciones (US-001)."""
        now = scanned_at or datetime.now(timezone.utc)
        if not qr_code or not qr_code.strip():
            return ScanResult(
                qr_code=qr_code,
                status=ScanStatus.INVALID,
                message="Codigo QR ilegible o vacio. Intente escanear de nuevo.",
                icon="error",
                admitted=False,
            )

        with self._lock:
            if self._emergency_active:
                return ScanResult(
                    qr_code=qr_code,
                    status=ScanStatus.EMERGENCY_SUSPENDED,
                    message="Accesos Suspendidos por cierre de emergencia.",
                    icon="lock",
                    admitted=False,
                    recoverable=False,
                )

            if not is_online:
                self._offline_queue.append(
                    OfflinePendingScan(qr_code=qr_code, device_id=device_id, attempted_at=now)
                )
                return ScanResult(
                    qr_code=qr_code,
                    status=ScanStatus.PENDING_OFFLINE,
                    message="Sin conexion: intento registrado como pendiente hasta confirmar unicidad.",
                    icon="clock",
                    admitted=False,
                )

            return self._validate_ticket_unlocked(qr_code, now)

    def _validate_ticket_unlocked(self, qr_code: str, now: datetime) -> ScanResult:
        """Valida autenticidad, unicidad y aforo de un QR con el lock adquirido."""
        ticket = self._tickets.get(qr_code)
        if ticket is None:
            return ScanResult(
                qr_code=qr_code,
                status=ScanStatus.INVALID,
                message="Codigo QR desconocido. Verifique la entrada e intente de nuevo.",
                icon="error",
                admitted=False,
            )

        expected_sig = compute_qr_signature(ticket.qr_code, ticket.event_id)
        if not hmac.compare_digest(ticket.signature, expected_sig):
            return ScanResult(
                qr_code=qr_code,
                status=ScanStatus.INVALID,
                message="Codigo QR alterado o no autentico. Acceso denegado.",
                icon="error",
                admitted=False,
            )

        if qr_code in self._validated_qrs:
            return ScanResult(
                qr_code=qr_code,
                status=ScanStatus.DUPLICATE,
                message="Entrada Duplicada: este codigo QR ya fue utilizado.",
                icon="warning",
                admitted=False,
            )

        if self._current_occupancy_unlocked() >= self._max_capacity:
            return ScanResult(
                qr_code=qr_code,
                status=ScanStatus.CAPACITY_FULL,
                message="Aforo completo (100%): nuevos accesos bloqueados temporalmente.",
                icon="stop",
                admitted=False,
            )

        self._validated_qrs[qr_code] = now
        return ScanResult(
            qr_code=qr_code,
            status=ScanStatus.PERMITTED,
            message="Acceso Permitido",
            icon="check",
            admitted=True,
            validated_at=now,
        )

    def sync_offline_scans(self, synced_at: datetime | None = None) -> list[ScanResult]:
        """Sincroniza intentos offline confirmando como maximo una entrada por QR (US-001)."""
        with self._lock:
            pending = list(self._offline_queue)
            self._offline_queue.clear()

        results: list[ScanResult] = []
        for item in pending:
            results.append(
                self.scan_qr(
                    qr_code=item.qr_code,
                    device_id=item.device_id,
                    is_online=True,
                    scanned_at=synced_at or item.attempted_at,
                )
            )
        return results

    def is_qr_validated(self, qr_code: str) -> bool:
        """Indica si un codigo QR ya fue validado en puerta."""
        with self._lock:
            return qr_code in self._validated_qrs


    def set_sync_status(self, is_synced: bool) -> None:
        """Actualiza el estado de conectividad/sincronizacion de la fuente de aforo (US-002)."""
        with self._lock:
            self._is_synced = is_synced

    def get_occupancy_snapshot(self, checked_at: datetime | None = None) -> OccupancySnapshot:
        """Devuelve el contador de aforo sincronizado y las alertas aplicables (US-002)."""
        now = checked_at or datetime.now(timezone.utc)
        with self._lock:
            validated = len(self._validated_qrs)
            exits = len(self._confirmed_exits)
            current = self._current_occupancy_unlocked()
            ratio = current / self._max_capacity
            is_confirmed = self._is_synced

            if not is_confirmed:
                alert_level = OccupancyAlertLevel.UNCONFIRMED
                alert_text = "Dato de aforo no confirmado: fuente desactualizada."
                alert_icon = "sync_problem"
                sound_alert = False
                entry_blocked = False
            elif current >= self._max_capacity:
                alert_level = OccupancyAlertLevel.FULL_100
                alert_text = "Aforo completo (100%): escaneos bloqueados."
                alert_icon = "block"
                sound_alert = True
                entry_blocked = True
            elif ratio >= 0.90:
                alert_level = OccupancyAlertLevel.WARNING_90
                alert_text = "Advertencia: aforo igual o superior al 90%."
                alert_icon = "warning"
                sound_alert = False
                entry_blocked = False
            else:
                alert_level = OccupancyAlertLevel.NORMAL
                alert_text = "Aforo dentro de limites normales."
                alert_icon = "check_circle"
                sound_alert = False
                entry_blocked = False

            return OccupancySnapshot(
                current_occupancy=current,
                max_capacity=self._max_capacity,
                validated_entries=validated,
                confirmed_exits=exits,
                occupancy_ratio=round(ratio, 4),
                alert_level=alert_level,
                alert_text=alert_text,
                alert_icon=alert_icon,
                blinking=False,
                sound_alert=sound_alert,
                entry_blocked=entry_blocked,
                is_confirmed=is_confirmed,
                updated_at=now,
            )


    def register_manual_exit(
        self,
        request_id: str,
        recorded_at: datetime | None = None,
        is_online: bool = True,
    ) -> ExitResult:
        """Registra una salida manual de forma idempotente sin permitir aforo negativo (US-003)."""
        now = recorded_at or datetime.now(timezone.utc)
        with self._lock:
            current = self._current_occupancy_unlocked()
            if not is_online:
                return ExitResult(
                    request_id=request_id,
                    applied=False,
                    pending=True,
                    message="Salida pendiente de confirmacion por falta de conexion.",
                    current_occupancy=current,
                )

            if request_id in self._confirmed_exits:
                return ExitResult(
                    request_id=request_id,
                    applied=False,
                    pending=False,
                    message="Salida ya registrada previamente (solicitud idempotente).",
                    current_occupancy=current,
                    recorded_at=self._confirmed_exits[request_id],
                )

            if current <= 0:
                return ExitResult(
                    request_id=request_id,
                    applied=False,
                    pending=False,
                    message="No se aplico la salida: el aforo actual ya es cero.",
                    current_occupancy=0,
                )

            self._confirmed_exits[request_id] = now
            new_occupancy = self._current_occupancy_unlocked()
            return ExitResult(
                request_id=request_id,
                applied=True,
                pending=False,
                message="Salida registrada correctamente.",
                current_occupancy=new_occupancy,
                recorded_at=now,
            )

    def get_exit_log(self) -> list[ExitRecord]:
        """Devuelve el registro interno de salidas confirmadas con su hora exacta (US-003)."""
        with self._lock:
            return [
                ExitRecord(request_id=req_id, recorded_at=ts)
                for req_id, ts in self._confirmed_exits.items()
            ]


    def get_emergency_state(self) -> DoorEmergencyState:
        """Consulta el estado actual de cierre de emergencia de puertas (US-004)."""
        with self._lock:
            return self._build_emergency_state_unlocked()

    def _build_emergency_state_unlocked(self) -> DoorEmergencyState:
        if self._emergency_active:
            return DoorEmergencyState(
                active=True,
                banner_text="Accesos Suspendidos",
                banner_icon="emergency_lock",
                camera_blocked=True,
                confirmed_devices=self._confirmed_devices,
                unconfirmed_devices=self._unconfirmed_devices,
                updated_at=self._emergency_updated_at,
            )
        return DoorEmergencyState(
            active=False,
            banner_text="Accesos Operativos",
            banner_icon="check_circle",
            camera_blocked=False,
            confirmed_devices=self._confirmed_devices,
            unconfirmed_devices=self._unconfirmed_devices,
            updated_at=self._emergency_updated_at,
        )

    def activate_emergency_closure(
        self,
        actor_role: UserRole,
        double_confirmed: bool,
        connected_devices: tuple[str, ...] = ("DOOR-01",),
        offline_devices: tuple[str, ...] = (),
        connection_ok: bool = True,
        triggered_at: datetime | None = None,
    ) -> EmergencyActionResult:
        """Activa el cierre de puertas por emergencia tras doble confirmacion de Gerente (US-004)."""
        now = triggered_at or datetime.now(timezone.utc)
        with self._lock:
            if actor_role != UserRole.GERENTE:
                return EmergencyActionResult(
                    success=False,
                    message="Permiso denegado: solo el rol Gerente puede activar el cierre.",
                    state=self._build_emergency_state_unlocked(),
                )
            if not double_confirmed:
                return EmergencyActionResult(
                    success=False,
                    message="Confirmacion requerida: ¿Seguro que desea bloquear los accesos?",
                    state=self._build_emergency_state_unlocked(),
                )
            if not connection_ok:
                return EmergencyActionResult(
                    success=False,
                    message="Sin conexion: no se pudo confirmar el cierre de emergencia.",
                    state=self._build_emergency_state_unlocked(),
                )
            self._emergency_active = True
            self._confirmed_devices = tuple(connected_devices)
            self._unconfirmed_devices = tuple(offline_devices)
            self._emergency_updated_at = now
            return EmergencyActionResult(
                success=True,
                message="Accesos Suspendidos: cierre de emergencia propagado.",
                state=self._build_emergency_state_unlocked(),
            )

    def deactivate_emergency_closure(
        self,
        actor_role: UserRole,
        reopened_at: datetime | None = None,
    ) -> EmergencyActionResult:
        """Revierte el cierre de emergencia exclusivamente por un Gerente (US-004)."""
        now = reopened_at or datetime.now(timezone.utc)
        with self._lock:
            if actor_role != UserRole.GERENTE:
                return EmergencyActionResult(
                    success=False,
                    message="Permiso denegado: solo el rol Gerente puede reanudar los accesos.",
                    state=self._build_emergency_state_unlocked(),
                )
            self._emergency_active = False
            self._emergency_updated_at = now
            return EmergencyActionResult(
                success=True,
                message="Actividad normal reanudada.",
                state=self._build_emergency_state_unlocked(),
            )


    def get_hourly_access_history(
        self,
        timezone_name: str | None = "Europe/Madrid",
        is_available: bool = True,
    ) -> AccessHistoryReport:
        """Agrupa las entradas validadas de la sesion actual en franjas de 60 minutos (US-005)."""
        if not is_available:
            return AccessHistoryReport(
                session_id=self._session_id,
                timezone_name=timezone_name,
                status="UNAVAILABLE",
                message="Historial no disponible temporalmente. Reintente mas tarde.",
                buckets=(),
                total_entries=0,
                is_empty=True,
                is_confirmed=False,
            )

        if not timezone_name:
            return AccessHistoryReport(
                session_id=self._session_id,
                timezone_name=None,
                status="TIMEZONE_PENDING",
                message="Zona horaria no configurada: intervalo pendiente de configuracion.",
                buckets=(),
                total_entries=0,
                is_empty=True,
                is_confirmed=False,
            )

        tz = _resolve_timezone(timezone_name)
        if tz is None:
            return AccessHistoryReport(
                session_id=self._session_id,
                timezone_name=timezone_name,
                status="TIMEZONE_INVALID",
                message="Zona horaria invalida.",
                buckets=(),
                total_entries=0,
                is_empty=True,
                is_confirmed=False,
            )

        with self._lock:
            timestamps = list(self._validated_qrs.values())
            session_id = self._session_id

        if not timestamps:
            return AccessHistoryReport(
                session_id=session_id,
                timezone_name=timezone_name,
                status="EMPTY",
                message="Todavia no hay accesos registrados en la sesion actual.",
                buckets=(),
                total_entries=0,
                is_empty=True,
                is_confirmed=True,
            )

        counts: dict[tuple[int, int, int, int], tuple[str, int]] = {}
        for ts in timestamps:
            local_ts = ts.astimezone(tz)
            bucket_key = (local_ts.year, local_ts.month, local_ts.day, local_ts.hour)
            label = f"{local_ts.strftime('%H')}:00-{local_ts.strftime('%H')}:59"
            _, prev_count = counts.get(bucket_key, (label, 0))
            counts[bucket_key] = (label, prev_count + 1)

        buckets = tuple(
            HourlyAccessBucket(hour_label=counts[key][0], count=counts[key][1])
            for key in sorted(counts)
        )
        return AccessHistoryReport(
            session_id=session_id,
            timezone_name=timezone_name,
            status="OK",
            message="Historial de accesos por franja horaria actualizado.",
            buckets=buckets,
            total_entries=len(timestamps),
            is_empty=False,
            is_confirmed=True,
        )

    def close_session(self, next_session_id: str) -> None:
        """Cierra la jornada actual y reinicia los datos de la sesion nocturna (US-005)."""
        with self._lock:
            self._validated_qrs.clear()
            self._confirmed_exits.clear()
            self._offline_queue.clear()
            self._initial_occupancy = 0
            self._session_id = next_session_id
