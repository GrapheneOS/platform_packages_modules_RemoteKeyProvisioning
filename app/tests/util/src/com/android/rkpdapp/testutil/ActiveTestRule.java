/**
 * Copyright (C) 2026 The Android Open Source Project
 *
 * <p>Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file
 * except in compliance with the License. You may obtain a copy of the License at
 *
 * <p>http://www.apache.org/licenses/LICENSE-2.0
 *
 * <p>Unless required by applicable law or agreed to in writing, software distributed under the
 * License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 * express or implied. See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.rkpdapp.testutil;

import com.android.rkpdapp.ConfirmCertificates;

import org.junit.rules.TestWatcher;
import org.junit.runner.Description;

/** A JUnit Rule that registers tests to the global active test list while they run. */
public class ActiveTestRule extends TestWatcher {
    @Override
    protected void starting(Description description) {
        ConfirmCertificates.addActiveInstrumentationTest(description.getDisplayName());
    }

    @Override
    protected void finished(Description description) {
        ConfirmCertificates.removeActiveInstrumentationTest(description.getDisplayName());
    }
}
