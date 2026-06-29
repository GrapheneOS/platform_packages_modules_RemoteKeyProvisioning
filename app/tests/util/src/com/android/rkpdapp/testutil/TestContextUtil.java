/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.rkpdapp.testutil;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import org.mockito.Mockito;

/** Utility class to isolate SharedPreferences state for RKPD tests. */
public class TestContextUtil {
    private static final String TEST_PREFS_NAME = "rkpdapp_test_prefs";

    /**
     * Creates a spied context that isolates SharedPreferences to a test-specific file, correctly
     * handling both credential-protected and device-protected storage.
     */
    public static Context createIsolatedContext(Context realContext) {
        Context spyContext = Mockito.spy(new ContextWrapper(realContext));
        Context realDeContext = realContext.createDeviceProtectedStorageContext();
        Context spyDeContext = Mockito.spy(new ContextWrapper(realDeContext));

        SharedPreferences testPrefs =
                realContext.getSharedPreferences(TEST_PREFS_NAME, Context.MODE_PRIVATE);
        testPrefs.edit().clear().commit();

        doReturn(spyContext).when(spyContext).getApplicationContext();
        doReturn(spyDeContext).when(spyDeContext).getApplicationContext();

        doReturn(spyDeContext).when(spyContext).createDeviceProtectedStorageContext();

        // Redirect getSharedPreferences on both spies to the test-specific preferences
        doReturn(testPrefs).when(spyContext).getSharedPreferences(anyString(), anyInt());
        doReturn(testPrefs).when(spyDeContext).getSharedPreferences(anyString(), anyInt());

        return spyContext;
    }

    /** Clears and deletes the test SharedPreferences file from disk. */
    public static void cleanUp(Context realContext) {
        realContext
                .getSharedPreferences(TEST_PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit();
        realContext.deleteSharedPreferences(TEST_PREFS_NAME);
    }
}
