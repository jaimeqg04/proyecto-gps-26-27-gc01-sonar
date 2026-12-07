"""Servicio de mapa de mesas VIP, botellas y pago compartido simulado (EP-004)."""
from __future__ import annotations

import hashlib
import threading
from datetime import datetime, timedelta, timezone

from nightshift.vip.models import (
    BottleProduct,
    BottleSelectionSummary,
    OrderLine,
    PaymentSimulationResult,
    SharedPaymentSession,
    SplitPaymentStatus,
    TableMapSnapshot,
    TableReservationResult,
    TableStatus,
    VipTable,
)

_BASE_SHARE_URL = "https://velvetnights.synthetic.local/vip/pago"


class VipService:
    """Gestiona plano de mesas VIP, preseleccion de botellas y pagos compartidos."""

    def __init__(self, tables: list[VipTable] | None = None) -> None:
        self._lock = threading.Lock()
        self._tables: dict[str, VipTable] = {}
        initial_tables = self._default_synthetic_tables() if tables is None else tables
        for table in initial_tables:
            self._tables[table.table_id] = table
        self._bottle_orders: dict[str, dict[str, int]] = {}
        self._catalog: dict[str, object] = {}
        self._payment_sessions: dict[str, dict[str, object]] = {}

    @staticmethod
    def _default_synthetic_tables() -> list[VipTable]:
        return [
            VipTable("VIP-A1", "Cabina DJ", 0, 0, 250.0, 6, TableStatus.FREE, "check"),
            VipTable("VIP-A2", "Cabina DJ", 0, 1, 300.0, 8, TableStatus.FREE, "check"),
            VipTable("VIP-B1", "Pista Principal", 1, 0, 180.0, 5, TableStatus.FREE, "check"),
            VipTable("VIP-B2", "Terraza", 1, 1, 150.0, 4, TableStatus.FREE, "check"),
        ]

    def get_table_map(self, is_confirmed: bool = True) -> TableMapSnapshot:
        """Devuelve el plano de mesas VIP con texto e icono accesible (US-014)."""
        if not is_confirmed:
            return TableMapSnapshot(
                tables=(),
                is_confirmed=False,
                message="Disponibilidad no confirmada. No se puede garantizar el estado actual.",
            )
        with self._lock:
            ordered = tuple(sorted(self._tables.values(), key=lambda t: (t.row, t.col)))
        if not ordered:
            return TableMapSnapshot(
                tables=(),
                is_confirmed=True,
                message="No hay mesas VIP disponibles en el catalogo.",
            )
        return TableMapSnapshot(
            tables=ordered,
            is_confirmed=True,
            message="Mapa de mesas VIP actualizado.",
        )

    def get_table_details(self, table_id: str) -> VipTable | None:
        """Obtiene precio minimo y capacidad maxima de una mesa concreta (US-014)."""
        with self._lock:
            return self._tables.get(table_id)

    def reserve_table(
        self,
        table_id: str,
        synthetic_identity: str,
        connection_ok: bool = True,
    ) -> TableReservationResult:
        """Confirma reserva de una mesa libre evitando colisiones concurrentes (US-014)."""
        if not connection_ok:
            return TableReservationResult(
                success=False,
                message="Conexion perdida: resultado no confirmado. Reintente mas tarde.",
            )
        with self._lock:
            table = self._tables.get(table_id)
            if table is None:
                return TableReservationResult(
                    success=False,
                    message="La mesa seleccionada no existe.",
                )
            if table.status != TableStatus.FREE:
                return TableReservationResult(
                    success=False,
                    message="La mesa ya no esta disponible. Elija otra mesa libre.",
                    table=table,
                )
            updated = VipTable(
                table_id=table.table_id,
                zone_name=table.zone_name,
                row=table.row,
                col=table.col,
                min_spend=table.min_spend,
                max_people=table.max_people,
                status=TableStatus.OCCUPIED,
                status_icon="lock",
                reserved_by=synthetic_identity,
            )
            self._tables[table_id] = updated
            return TableReservationResult(
                success=True,
                message="Mesa VIP reservada correctamente.",
                table=updated,
            )


    def _ensure_bottle_catalog_unlocked(self) -> dict[str, BottleProduct]:
        if not self._catalog:
            defaults = [
                BottleProduct("BOT-01", "Vodka Velvet Reserve 70cl", "Destilados", 120.0),
                BottleProduct("BOT-02", "Gin Midnight Botanical 70cl", "Destilados", 110.0),
                BottleProduct("BOT-03", "Champagne Starlight Brut", "Espumosos", 160.0),
                BottleProduct("BOT-04", "Pack Refrescos Premium (10 uds)", "Complementos", 30.0),
            ]
            for prod in defaults:
                self._catalog[prod.product_id] = prod
        return self._catalog  # type: ignore[return-value]

    def list_bottle_catalog(self) -> tuple[BottleProduct, ...]:
        """Devuelve el catalogo estatico de botellas y complementos sinteticos (US-015)."""
        with self._lock:
            catalog = self._ensure_bottle_catalog_unlocked()
            return tuple(catalog.values())

    def add_bottle(self, table_id: str, product_id: str, quantity: int = 1) -> BottleSelectionSummary:
        """Anade botellas a la preseleccion de la mesa y recalcula total en tiempo real (US-015)."""
        if quantity <= 0:
            raise ValueError("La cantidad a anadir debe ser positiva.")
        with self._lock:
            if table_id not in self._tables:
                raise KeyError(f"Mesa desconocida: {table_id}")
            catalog = self._ensure_bottle_catalog_unlocked()
            if product_id not in catalog:
                raise KeyError(f"Producto desconocido: {product_id}")
            order = self._bottle_orders.setdefault(table_id, {})
            order[product_id] = order.get(product_id, 0) + quantity
            return self._build_bottle_summary_unlocked(table_id)

    def remove_bottle(
        self, table_id: str, product_id: str, quantity: int = 1
    ) -> BottleSelectionSummary:
        """Quita botellas de la preseleccion y recalcula total en tiempo real (US-015)."""
        if quantity <= 0:
            raise ValueError("La cantidad a quitar debe ser positiva.")
        with self._lock:
            if table_id not in self._tables:
                raise KeyError(f"Mesa desconocida: {table_id}")
            order = self._bottle_orders.setdefault(table_id, {})
            current_qty = order.get(product_id, 0)
            new_qty = max(0, current_qty - quantity)
            if new_qty == 0:
                order.pop(product_id, None)
            else:
                order[product_id] = new_qty
            return self._build_bottle_summary_unlocked(table_id)

    def get_bottle_selection(self, table_id: str) -> BottleSelectionSummary:
        """Consulta el resumen actual de preseleccion de botellas para una mesa (US-015)."""
        with self._lock:
            if table_id not in self._tables:
                raise KeyError(f"Mesa desconocida: {table_id}")
            return self._build_bottle_summary_unlocked(table_id)

    def _build_bottle_summary_unlocked(self, table_id: str) -> BottleSelectionSummary:
        table = self._tables[table_id]
        catalog = self._ensure_bottle_catalog_unlocked()
        order = self._bottle_orders.get(table_id, {})
        lines: list[OrderLine] = []
        total = 0.0
        for prod_id, qty in sorted(order.items()):
            prod = catalog[prod_id]
            sub = round(prod.price * qty, 2)
            lines.append(OrderLine(product=prod, quantity=qty, subtotal=sub))
            total += sub
        total = round(total, 2)
        remaining = round(max(0.0, table.min_spend - total), 2)
        return BottleSelectionSummary(
            table_id=table_id,
            lines=tuple(lines),
            total_amount=total,
            min_spend=table.min_spend,
            meets_minimum=total >= table.min_spend,
            remaining_to_minimum=remaining,
        )


    def create_shared_payment(
        self,
        table_id: str,
        num_friends: int,
        created_at: datetime | None = None,
    ) -> SharedPaymentSession:
        """Crea un enlace de pago fraccionado a partes iguales con caducidad de 24h (US-016)."""
        if num_friends <= 0:
            raise ValueError("El numero de amigos debe ser al menos 1.")
        now = created_at or datetime.now(timezone.utc)
        with self._lock:
            if table_id not in self._tables:
                raise KeyError(f"Mesa desconocida: {table_id}")
            summary = self._build_bottle_summary_unlocked(table_id)
            total_amount = summary.total_amount if summary.total_amount > 0 else summary.min_spend
            share = round(total_amount / num_friends, 2)
            token = "PAY-" + hashlib.sha256(
                f"{table_id}:{num_friends}:{now.isoformat()}".encode("utf-8")
            ).hexdigest()[:10].upper()
            expires = now + timedelta(hours=24)

            table = self._tables[table_id]
            self._tables[table_id] = VipTable(
                table_id=table.table_id,
                zone_name=table.zone_name,
                row=table.row,
                col=table.col,
                min_spend=table.min_spend,
                max_people=table.max_people,
                status=TableStatus.PENDING_PAYMENT,
                status_icon="hourglass",
                reserved_by=table.reserved_by,
            )

            state: dict[str, object] = {
                "share_token": token,
                "share_url": f"{_BASE_SHARE_URL}/{token}",
                "table_id": table_id,
                "total_amount": round(total_amount, 2),
                "num_friends": num_friends,
                "share_per_friend": share,
                "paid_amount": 0.0,
                "paid_participants": [],
                "created_at": now,
                "expires_at": expires,
            }
            self._payment_sessions[token] = state
            return self._snapshot_payment_unlocked(state, now)

    def simulate_participant_payment(
        self,
        share_token: str,
        participant_id: str,
        amount: float,
        paid_at: datetime | None = None,
    ) -> PaymentSimulationResult:
        """Simula el pago de un amigo controlando exceso de importe y expiracion 24h (US-016)."""
        now = paid_at or datetime.now(timezone.utc)
        with self._lock:
            state = self._payment_sessions.get(share_token)
            if state is None:
                return PaymentSimulationResult(
                    success=False,
                    message="Enlace de pago compartido no encontrado.",
                )

            expires_at: datetime = state["expires_at"]  # type: ignore[assignment]
            if now > expires_at:
                snap = self._snapshot_payment_unlocked(state, now)
                return PaymentSimulationResult(
                    success=False,
                    message="El enlace de pago compartido ha expirado tras 24 horas.",
                    session=snap,
                )

            paid_participants: list[str] = state["paid_participants"]  # type: ignore[assignment]
            if participant_id in paid_participants:
                snap = self._snapshot_payment_unlocked(state, now)
                return PaymentSimulationResult(
                    success=False,
                    message="Este participante ya completo su pago.",
                    session=snap,
                )

            total_amount: float = state["total_amount"]  # type: ignore[assignment]
            paid_amount: float = state["paid_amount"]  # type: ignore[assignment]
            num_friends: int = state["num_friends"]  # type: ignore[assignment]
            share_per_friend: float = state["share_per_friend"]  # type: ignore[assignment]

            is_last = len(paid_participants) == num_friends - 1
            expected_max = round(total_amount - paid_amount, 2) if is_last else share_per_friend
            if amount <= 0 or round(amount, 2) > round(expected_max + 0.01, 2):
                snap = self._snapshot_payment_unlocked(state, now)
                return PaymentSimulationResult(
                    success=False,
                    message=(
                        "Importe invalido: no puede superar su parte "
                        f"({expected_max:.2f} EUR)."
                    ),
                    session=snap,
                )

            new_paid = round(min(total_amount, paid_amount + amount), 2)
            state["paid_amount"] = new_paid
            paid_participants.append(participant_id)

            snap = self._snapshot_payment_unlocked(state, now)
            if snap.status == SplitPaymentStatus.CONFIRMED:
                table_id: str = state["table_id"]  # type: ignore[assignment]
                table = self._tables[table_id]
                self._tables[table_id] = VipTable(
                    table_id=table.table_id,
                    zone_name=table.zone_name,
                    row=table.row,
                    col=table.col,
                    min_spend=table.min_spend,
                    max_people=table.max_people,
                    status=TableStatus.OCCUPIED,
                    status_icon="check_circle",
                    reserved_by=table.reserved_by,
                )

            return PaymentSimulationResult(
                success=True,
                message="Pago simulado registrado correctamente.",
                session=snap,
            )

    def _snapshot_payment_unlocked(
        self, state: dict[str, object], ref_time: datetime
    ) -> SharedPaymentSession:
        total_amount: float = state["total_amount"]  # type: ignore[assignment]
        paid_amount: float = state["paid_amount"]  # type: ignore[assignment]
        expires_at: datetime = state["expires_at"]  # type: ignore[assignment]
        paid_participants: list[str] = state["paid_participants"]  # type: ignore[assignment]
        progress = round((paid_amount / total_amount) * 100.0, 2) if total_amount > 0 else 100.0
        if progress >= 100.0:
            status = SplitPaymentStatus.CONFIRMED
            progress = 100.0
        elif ref_time > expires_at:
            status = SplitPaymentStatus.EXPIRED
        else:
            status = SplitPaymentStatus.IN_PROGRESS

        return SharedPaymentSession(
            share_token=state["share_token"],  # type: ignore[arg-type]
            share_url=state["share_url"],  # type: ignore[arg-type]
            table_id=state["table_id"],  # type: ignore[arg-type]
            total_amount=total_amount,
            num_friends=state["num_friends"],  # type: ignore[arg-type]
            share_per_friend=state["share_per_friend"],  # type: ignore[arg-type]
            paid_amount=paid_amount,
            progress_percent=progress,
            status=status,
            paid_participants=tuple(paid_participants),
            created_at=state["created_at"],  # type: ignore[arg-type]
            expires_at=expires_at,
        )
