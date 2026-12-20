package gas

import "testing"

func TestExecuteRequiresActualGasUsed(t *testing.T) {
	fm := NewFeeMarket()
	fm.SetBalanceProvider(func(string) (uint64, bool) { return 1 << 60, true })
	tx := &Transaction{From: "a", GasLimit: 21000, MaxFeePerGas: 2000, MaxPriorityFee: 10}
	if _, _, err := fm.ExecuteTransaction(tx); err == nil {
		t.Fatal("execution without actual gas used must fail, not assume 70%")
	}
	tx.GasUsed = 21000
	burned, reward, err := fm.ExecuteTransaction(tx)
	if err != nil || burned == 0 || reward == 0 {
		t.Fatalf("valid execution failed: burned=%d reward=%d err=%v", burned, reward, err)
	}
}
