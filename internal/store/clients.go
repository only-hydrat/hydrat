package store

import (
	"context"
	"fmt"
	"time"

	"github.com/only-hydrat/hydrat/internal/wireguard"
)

type ClientRecord struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Address         string `json:"address"`
	PublicKey       string `json:"public_key"`
	Paused          bool   `json:"paused"`
	I2PEnabled      bool   `json:"i2p_enabled"`
	OnionEnabled    bool   `json:"onion_enabled"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
	LastTrafficAt   *int64 `json:"last_traffic_at,omitempty"`
	LatestHandshake *int64 `json:"latest_handshake,omitempty"`
	RXBytes         int64  `json:"rx_bytes"`
	TXBytes         int64  `json:"tx_bytes"`
}

const ClientInactiveAfter = 5 * time.Minute

func (client ClientRecord) RouteReserved(now time.Time) bool {
	return !client.Paused && client.LastTrafficAt != nil &&
		*client.LastTrafficAt <= now.Unix() && now.Unix()-*client.LastTrafficAt < int64(ClientInactiveAfter/time.Second)
}

const peerActivityUpdate = `UPDATE clients SET
        last_traffic_at=CASE WHEN ? IS NOT NULL THEN MAX(COALESCE(last_traffic_at,0),?) ELSE last_traffic_at END,
        latest_handshake=?, activity_seen=1, rx_bytes=?, tx_bytes=?, updated_at=? WHERE id=?`

// Presence uses the gateway's decrypted-packet timestamp. WireGuard counters
// also include handshake and keepalive packets.
func peerActivityArgs(id string, at time.Time, peer wireguard.PeerActivity) []any {
	traffic := peer.LastUserTraffic
	if traffic.After(at) {
		traffic = at
	}
	return []any{unixOrNil(traffic), unixOrNil(traffic), unixOrNil(peer.LatestHandshake), peer.RXBytes, peer.TXBytes, at.Unix(), id}
}

func (store *Store) RecordPeerActivity(ctx context.Context, id string, at time.Time, peer wireguard.PeerActivity) error {
	result, err := store.db.ExecContext(ctx, peerActivityUpdate, peerActivityArgs(id, at, peer)...)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}

// Resolve public keys and apply the sample in the same transaction. Peers
// removed since the gateway poll must not update a replacement client.
func (store *Store) RecordPeerActivities(ctx context.Context, at time.Time, peers []wireguard.PeerActivity) error {
	if len(peers) == 0 {
		return ctx.Err()
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT public_key,id FROM clients ORDER BY address,id")
	if err != nil {
		return err
	}
	defer rows.Close()
	ids := make(map[string]string, len(peers))
	for rows.Next() {
		var key, id string
		if err := rows.Scan(&key, &id); err != nil {
			return err
		}
		ids[key] = id
	}
	if err := rows.Err(); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, peerActivityUpdate)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, peer := range peers {
		id, ok := ids[peer.PublicKey]
		if !ok {
			continue
		}
		result, err := stmt.ExecContext(ctx, peerActivityArgs(id, at, peer)...)
		if err != nil {
			return err
		}
		if err := requireAffected(result, "client"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (store *Store) PutClient(ctx context.Context, client ClientRecord, wireGuardConfig string) error {
	if client.ID == "" || client.Name == "" || client.Address == "" || wireGuardConfig == "" {
		return fmt.Errorf("client ID, name, address and config are required")
	}
	encrypted, err := store.box.Seal("client:"+client.ID, []byte(wireGuardConfig))
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = store.db.ExecContext(ctx, `
        INSERT INTO clients(id, name, address, public_key, encrypted_config, paused, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name=excluded.name, address=excluded.address, public_key=excluded.public_key,
          encrypted_config=excluded.encrypted_config, paused=excluded.paused, updated_at=excluded.updated_at
    `, client.ID, client.Name, client.Address, client.PublicKey, encrypted, client.Paused, now, now)
	return err
}

// EnsureLocalDevice creates a routing profile without provisioning a peer.
// The local application calls this on its own database.
func (store *Store) EnsureLocalDevice(ctx context.Context, id, name, cidr string) error {
	now := time.Now().Unix()
	result, err := store.db.ExecContext(ctx, `
		INSERT INTO clients(id, name, address, public_key, encrypted_config, created_at, updated_at)
		SELECT ?, ?, ?, '', X'', ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM clients WHERE id <> ?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, address=excluded.address
		WHERE clients.public_key='' AND length(clients.encrypted_config)=0
	`, id, name, cidr, now, now, id)
	if err != nil {
		return err
	}
	return requireAffected(result, "local device")
}

func (store *Store) ListClients(ctx context.Context) ([]ClientRecord, error) {
	rows, err := store.db.QueryContext(ctx, `
        SELECT id, name, address, public_key, paused, created_at, updated_at, last_traffic_at, rx_bytes, tx_bytes, latest_handshake, onion_enabled, i2p_enabled
        FROM clients ORDER BY address, id
    `)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]ClientRecord, 0)
	for rows.Next() {
		var client ClientRecord
		if err := rows.Scan(&client.ID, &client.Name, &client.Address, &client.PublicKey, &client.Paused,
			&client.CreatedAt, &client.UpdatedAt, &client.LastTrafficAt, &client.RXBytes, &client.TXBytes, &client.LatestHandshake, &client.OnionEnabled, &client.I2PEnabled); err != nil {
			return nil, err
		}
		result = append(result, client)
	}
	return result, rows.Err()
}

func (store *Store) ClientConfig(ctx context.Context, id string) (string, error) {
	var encrypted []byte
	if err := store.db.QueryRowContext(ctx, `SELECT encrypted_config FROM clients WHERE id=? AND length(encrypted_config)>0`, id).Scan(&encrypted); err != nil {
		return "", err
	}
	plain, err := store.box.Open("client:"+id, encrypted)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (store *Store) UpdateClient(ctx context.Context, id, name string, paused bool) error {
	result, err := store.db.ExecContext(ctx, `UPDATE clients SET name=?, paused=?, updated_at=? WHERE id=?`, name, paused, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}

// UpdateClientNetworkOptions changes permissions atomically with other client options.
func (store *Store) UpdateClientNetworkOptions(ctx context.Context, id, name string, paused bool, onion, i2p *bool) error {
	result, err := store.db.ExecContext(ctx, `UPDATE clients SET name=?,paused=?,onion_enabled=COALESCE(?,onion_enabled),i2p_enabled=COALESCE(?,i2p_enabled),updated_at=? WHERE id=?`, name, paused, onion, i2p, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}

func (store *Store) DeleteClient(ctx context.Context, id string) error {
	result, err := store.db.ExecContext(ctx, `DELETE FROM clients WHERE id=?`, id)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}

func (store *Store) SetOnionEnabled(ctx context.Context, id string, enabled bool) error {
	result, err := store.db.ExecContext(ctx, `UPDATE clients SET onion_enabled=?, updated_at=? WHERE id=?`, enabled, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}

func (store *Store) RecordActivity(ctx context.Context, id string, at time.Time, rxBytes, txBytes int64) error {
	result, err := store.db.ExecContext(ctx, `
        UPDATE clients SET
          last_traffic_at=CASE WHEN activity_seen=1 AND (rx_bytes != ? OR tx_bytes != ?) THEN ? ELSE last_traffic_at END,
          activity_seen=1, rx_bytes=?, tx_bytes=?, updated_at=? WHERE id=?
    `, rxBytes, txBytes, at.Unix(), rxBytes, txBytes, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}

func (store *Store) SetI2PEnabled(ctx context.Context, id string, enabled bool) error {
	result, err := store.db.ExecContext(ctx, `UPDATE clients SET i2p_enabled=?,updated_at=? WHERE id=?`, enabled, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	return requireAffected(result, "client")
}
