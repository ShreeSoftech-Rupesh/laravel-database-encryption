<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('test_users_v2', function (Blueprint $table): void {
            $table->increments('id');
            $table->text('name')->nullable();
            $table->string('name_bidx', 64)->nullable()->index();
            $table->text('email')->nullable();
            $table->string('email_bidx', 64)->nullable()->index();
            $table->text('token')->nullable();
            $table->string('token_bidx', 64)->nullable()->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('test_users_v2');
    }
};
