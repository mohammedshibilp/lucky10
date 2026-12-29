from datetime import datetime, timezone
from app.models.limit_rule import AgencyNumberLimit, BlockedNumberRule, GlobalLimitRule
from app.models.user import User, UserRole
from app.core.security import get_password_hash, create_access_token


def test_place_ticket_enforces_blocked_number(client, db_session, test_customer_user, customer_token_headers):
    db_session.add(
        BlockedNumberRule(
            id="blk_p3b_1",
            number="742",
            game_slot="1 PM Game",
            reason="Blocked",
            created_at=datetime.now(timezone.utc),
        )
    )
    db_session.commit()

    payload = {
        "gameSlot": "1 PM Game",
        "totalAmount": 10.0,
        "items": [{"number": "742", "count": 1.0, "type": "DIRECT", "unitPrice": 10.0, "totalAmount": 10.0}],
    }
    res = client.post("/api/customer/tickets", json=payload, headers=customer_token_headers)
    assert res.status_code == 400
    assert "Number cant be played" in res.json()["detail"]


def test_place_ticket_enforces_agency_limit_and_same_bill_sum(client, db_session, test_customer_user, customer_token_headers):
    db_session.add(
        AgencyNumberLimit(
            id="lim_p3b_1",
            agency_id=test_customer_user.id,
            agency_name=test_customer_user.name,
            number="555",
            game_slot="1 PM Game",
            max_count=50.0,
            created_at=datetime.now(timezone.utc),
        )
    )
    db_session.commit()

    # Exact limit succeeds
    t30 = {
        "gameSlot": "1 PM Game",
        "totalAmount": 300.0,
        "idempotencyKey": "idem-p3b-30",
        "items": [{"number": "555", "count": 30.0, "type": "DIRECT", "unitPrice": 10.0, "totalAmount": 300.0}],
    }
    assert client.post("/api/customer/tickets", json=t30, headers=customer_token_headers).status_code == 200

    # Retrying same idempotencyKey must still succeed (not falsely rejected by limit check)
    retry = client.post("/api/customer/tickets", json=t30, headers=customer_token_headers)
    assert retry.status_code == 200

    # Split rows in same bill exceeding remaining 20 must fail
    t_split_over = {
        "gameSlot": "1 PM Game",
        "totalAmount": 250.0,
        "idempotencyKey": "idem-p3b-over",
        "items": [
            {"number": "555", "count": 15.0, "type": "DIRECT", "unitPrice": 10.0, "totalAmount": 150.0},
            {"number": "555", "count": 10.0, "type": "DIRECT", "unitPrice": 10.0, "totalAmount": 100.0},
        ],
    }
    res_over = client.post("/api/customer/tickets", json=t_split_over, headers=customer_token_headers)
    assert res_over.status_code == 400
    assert "Number Overloaded" in res_over.json()["detail"]

    # Separate bet type (BOX) has its own count (matching frontend checkBetEligibility)
    t_box = {
        "gameSlot": "1 PM Game",
        "totalAmount": 200.0,
        "idempotencyKey": "idem-p3b-box",
        "items": [{"number": "555", "count": 20.0, "type": "BOX", "unitPrice": 10.0, "totalAmount": 200.0}],
    }
    assert client.post("/api/customer/tickets", json=t_box, headers=customer_token_headers).status_code == 200


def test_place_ticket_enforces_global_limit_when_enabled(client, db_session, test_customer_user, customer_token_headers):
    db_session.add(
        GlobalLimitRule(
            id="glob_p3b",
            default_max_count=10.0,
            is_enabled=True,
            game_slot="1 PM Game",
        )
    )
    db_session.commit()

    ok = {
        "gameSlot": "1 PM Game",
        "totalAmount": 100.0,
        "idempotencyKey": "idem-glob-ok",
        "items": [{"number": "123", "count": 10.0, "type": "DIRECT", "unitPrice": 10.0, "totalAmount": 100.0}],
    }
    over = {
        "gameSlot": "1 PM Game",
        "totalAmount": 10.0,
        "idempotencyKey": "idem-glob-over",
        "items": [{"number": "123", "count": 1.0, "type": "DIRECT", "unitPrice": 10.0, "totalAmount": 10.0}],
    }
    assert client.post("/api/customer/tickets", json=ok, headers=customer_token_headers).status_code == 200
    assert client.post("/api/customer/tickets", json=over, headers=customer_token_headers).status_code == 400


def test_customer_limits_requires_auth_and_scopes_to_agency(
    client, db_session, test_customer_user, test_admin_user, customer_token_headers, admin_token_headers
):
    other = User(
        id="other_agency_p3b",
        name="Other Agency",
        email="other_p3b@lucky10.com",
        username="other_p3b",
        password_hash=get_password_hash("pass12345"),
        role=UserRole.CUSTOMER,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    db_session.add_all([
        other,
        AgencyNumberLimit(
            id="lim_own",
            agency_id=test_customer_user.id,
            agency_name=test_customer_user.name,
            number="111",
            game_slot="ALL",
            max_count=20.0,
            created_at=datetime.now(timezone.utc),
        ),
        AgencyNumberLimit(
            id="lim_other",
            agency_id=other.id,
            agency_name=other.name,
            number="222",
            game_slot="ALL",
            max_count=30.0,
            created_at=datetime.now(timezone.utc),
        ),
    ])
    db_session.commit()

    # Unauthenticated rejected
    assert client.get("/api/customer/limits").status_code == 401

    # Customer sees only their own agency limit (not other agency's)
    cust_res = client.get("/api/customer/limits", headers=customer_token_headers)
    assert cust_res.status_code == 200
    cust_ids = [l["id"] for l in cust_res.json()["agencyLimits"]]
    assert "lim_own" in cust_ids
    assert "lim_other" not in cust_ids

    # Admin sees all
    admin_res = client.get("/api/customer/limits", headers=admin_token_headers)
    assert admin_res.status_code == 200
    admin_ids = [l["id"] for l in admin_res.json()["agencyLimits"]]
    assert "lim_own" in admin_ids
    assert "lim_other" in admin_ids
