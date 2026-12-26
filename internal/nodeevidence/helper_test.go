package nodeevidence

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRequest(t *testing.T) {
	id := strings.Repeat("a", 64)
	got, err := ParseRequest(id + "\n")
	require.NoError(t, err)
	require.Equal(t, id, got)
	for _, invalid := range []string{"", id, id + " ; id\n", strings.Repeat("A", 64) + "\n", "../" + id + "\n"} {
		_, err := ParseRequest(invalid)
		require.Error(t, err)
	}
}

func TestExtractDigestOmitsOtherMetadata(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	metadata := fmt.Sprintf(`{"Metadata":{"ImageRef":%q,"Config":{"Envs":[{"Value":"private-fixture"}]}}}`, digest)
	input := fmt.Sprintf(`{"Extensions":{"%s":{"value":%q}}}`, metadataKey, base64.StdEncoding.EncodeToString([]byte(metadata)))
	got, err := extractDigest([]byte(input))
	require.NoError(t, err)
	require.Equal(t, digest, got)
	require.NotContains(t, got, "private-fixture")
	for _, input := range []string{
		`{}`, `{"Extensions":{"io.cri-containerd.container.metadata":{"value":"not base64"}}}`,
		fmt.Sprintf(`{"Extensions":{"%s":{"value":%q}}}`, metadataKey, base64.StdEncoding.EncodeToString([]byte(`{"Metadata":{"ImageRef":"tag"}}`))),
	} {
		_, err := extractDigest([]byte(input))
		require.Error(t, err)
	}
}

func TestBoundedBufferRejectsExcess(t *testing.T) {
	buf := &boundedBuffer{limit: 4}
	_, err := buf.Write([]byte("1234"))
	require.NoError(t, err)
	_, err = buf.Write([]byte("5"))
	require.Error(t, err)
	require.Equal(t, "1234", buf.String())
}

func TestSettingsDisabledOrInvalid(t *testing.T) {
	client, err := FromSettings("", "", "", nil)
	require.NoError(t, err)
	require.Nil(t, client)
	for _, entries := range [][]string{{"bad"}, {"worker=host:22", "worker=other:22"}, {"worker=host=other"}} {
		_, err := FromSettings("user", "key", "known_hosts", entries)
		require.Error(t, err)
	}
	_, err = FromSettings("user", "", "", nil)
	require.Error(t, err)
}
