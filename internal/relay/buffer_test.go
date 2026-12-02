package relay

import "testing"

func TestSetBufferKB(t *testing.T) {
	prev := int(bufferKB.Load())
	t.Cleanup(func() { bufferKB.Store(int64(prev)) })
	if SetBufferKB(0) != 256 || pipeLimit() != 256*1024 {
		t.Fatal(pipeLimit())
	}
	if SetBufferKB(-3) != 256 {
		t.Fatal("negative")
	}
	if SetBufferKB(64) != 64 || pipeLimit() != 64*1024 {
		t.Fatal(pipeLimit())
	}
	if SetBufferKB(99999) != 4096 || pipeLimit() != 4096*1024 {
		t.Fatal(pipeLimit())
	}
}
