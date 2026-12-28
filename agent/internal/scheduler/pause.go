package scheduler

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// PauseFileName fica na pasta de dados do agente.
const PauseFileName = "auto-scan-paused"

// PauseFile guarda a última escolha do servidor para a varredura automática:
// o arquivo existe quando ela está desligada. Assim o agente que liga com a
// repetição desligada não varre antes de falar com o servidor.
type PauseFile struct{ path string }

// NewPauseFile usa a pasta de dados do agente.
func NewPauseFile(dataDir string) PauseFile {
	return PauseFile{path: filepath.Join(dataDir, PauseFileName)}
}

// Load diz se a varredura automática estava desligada.
func (p PauseFile) Load() (bool, error) {
	_, err := os.Stat(p.path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Save grava a escolha. Repetir o mesmo valor não muda nada.
func (p PauseFile) Save(paused bool) error {
	if !paused {
		if err := os.Remove(p.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	f, err := os.OpenFile(p.path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
