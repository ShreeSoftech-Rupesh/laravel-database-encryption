<?php

namespace ShreeSoftech\DBEncryption\Casts;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Crypt;
use ShreeSoftech\DBEncryption\Encrypter;

/**
 * @implements CastsAttributes<mixed, mixed>
 */
class EncryptedAttributeCast implements CastsAttributes
{
    /**
     * Decrypt the attribute value from storage (supports v1 and v2).
     *
     * @param  array<string, mixed>  $attributes
     */
    public function get(Model $model, string $key, mixed $value, array $attributes): mixed
    {
        if (!$this->isEncryptionEnabled($model) || $value === null || $value === '') {
            return $value;
        }

        if ($this->getVersion($model) < 2) {
            return Encrypter::decrypt($value);
        }

        try {
            return Crypt::decryptString((string) $value);
        } catch (DecryptException) {
            return Encrypter::decrypt($value);
        }
    }

    /**
     * Encrypt the attribute value for storage (supports v1 and v2).
     *
     * @param  array<string, mixed>  $attributes
     * @return mixed
     */
    public function set(Model $model, string $key, mixed $value, array $attributes): mixed
    {
        if (!$this->isEncryptionEnabled($model)) {
            return $value;
        }

        if ($this->getVersion($model) < 2) {
            return ($value === null || $value === '') ? $value : Encrypter::encrypt($value);
        }

        $bidxColumn = $key . '_bidx';
        if ($value === null || $value === '') {
            return [
                $key => $value,
                $bidxColumn => null,
            ];
        }

        $bidx = method_exists($model, 'blindIndex')
            ? $model->blindIndex($key, $value)
            : Encrypter::blindIndex($model->getTable(), $key, Encrypter::normalize($value));

        return [
            $key => Crypt::encryptString((string) $value),
            $bidxColumn => $bidx,
        ];
    }

    private function isEncryptionEnabled(Model $model): bool
    {
        if (property_exists($model, 'enableEncryption') && $model::$enableEncryption !== null) {
            return (bool) $model::$enableEncryption;
        }

        return (bool) Encrypter::config('enable_encryption', true);
    }

    private function getVersion(Model $model): int
    {
        if (method_exists($model, 'getEncryptionVersion')) {
            return $model->getEncryptionVersion();
        }

        return (int) Encrypter::config('version', 1);
    }
}
