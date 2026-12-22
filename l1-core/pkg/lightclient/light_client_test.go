package lightclient

import "testing"

func TestFastSyncFailsClosedWithoutFetcher(t *testing.T) {
	pool := NewLightClientPool()
	pool.RegisterClient("c1", "addr", MobileWallet, "ZRAX")
	pool.CreateCheckpoint(10, "hash", "root", nil, 0, 0)
	pool.RegisterSyncServer("s1", "127.0.0.1", 100, 100)
	if _, err := pool.FastSync("c1", 10); err == nil {
		t.Fatal("sync without a real header fetcher must fail closed")
	}
	pool.HeaderFetcher = func(from, to uint64) ([][]byte, error) {
		out := make([][]byte, 0, to-from)
		for i := from; i < to; i++ {
			out = append(out, []byte("header"))
		}
		return out, nil
	}
	res, err := pool.FastSync("c1", 10)
	if err != nil || !res.Success || res.BlocksSynced != 10 || res.DataUsed != 60 {
		t.Fatalf("fetcher sync wrong: %+v %v", res, err)
	}
}

// Batch 50: a short/empty header response must not mark synced.
func TestFastSyncRejectsShortHeaderResponse(t *testing.T) {
	pool := NewLightClientPool()
	pool.RegisterClient("c1", "addr", MobileWallet, "ZRAX")
	pool.CreateCheckpoint(10, "hash", "root", nil, 0, 0)
	pool.RegisterSyncServer("s1", "127.0.0.1", 100, 100)
	pool.HeaderFetcher = func(from, to uint64) ([][]byte, error) {
		return [][]byte{[]byte("only-one")}, nil
	}
	if _, err := pool.FastSync("c1", 10); err == nil {
		t.Fatal("short header response must fail closed")
	}
	if pool.Clients["c1"].SyncedBlock != 0 {
		t.Fatal("client must not advance on a short header response")
	}
	pool.HeaderFetcher = func(from, to uint64) ([][]byte, error) {
		out := make([][]byte, 0, to-from)
		for i := from; i < to; i++ {
			out = append(out, []byte{})
		}
		return out, nil
	}
	if _, err := pool.FastSync("c1", 10); err == nil {
		t.Fatal("empty headers must fail closed")
	}
}
