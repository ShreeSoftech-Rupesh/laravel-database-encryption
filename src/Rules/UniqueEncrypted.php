<?php

namespace ShreeSoftech\DBEncryption\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use ShreeSoftech\DBEncryption\Rules\Concerns\InteractsWithEncryptedTable;

class UniqueEncrypted implements ValidationRule
{
    use InteractsWithEncryptedTable;

    /**
     * Run the validation rule.
     *
     * @param  Closure(string, ?string=): \Illuminate\Translation\PotentiallyTranslatedString  $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if ($value === null || $value === '') {
            return;
        }

        if (!is_scalar($value)) {
            $fail('validation.string')->translate(['attribute' => $attribute]);

            return;
        }

        if ($this->encryptedRecordExists($attribute, $value)) {
            $fail('validation.unique')->translate(['attribute' => $attribute]);
        }
    }
}
