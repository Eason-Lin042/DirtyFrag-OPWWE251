package df.root;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {
    private static final String TAG = "DFRoot32";

    private ScrollView scrollView;
    private TextView status;
    private Button button;
    private volatile boolean running;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER_HORIZONTAL);
        root.setPadding(24, 28, 24, 24);

        button = new Button(this);
        button.setTextSize(18);
        button.setText("一键越狱");
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startExploit();
            }
        });

        scrollView = new ScrollView(this);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1.0f);
        scrollParams.topMargin = 12;

        status = new TextView(this);
        status.setTextSize(12);
        status.setGravity(Gravity.CENTER_HORIZONTAL);
        status.setText("DirtyFrag 32-bit\n开机后点按按钮即可获取临时 root");

        scrollView.addView(status);
        root.addView(button);
        root.addView(scrollView, scrollParams);
        setContentView(root);

        // 打开应用后自动执行，实现真正的一键操作。
        startExploit();
    }

    private void startExploit() {
        if (running) return;
        running = true;
        button.setEnabled(false);
        button.setText("执行中…");
        status.setText("正在执行 DirtyFrag…\n约需 9 秒\n");

        new Thread(new Runnable() {
            @Override
            public void run() {
                int rc = -1;
                try {
                    rc = ExploitRunner.run(getApplicationContext(), new ExploitRunner.Reporter() {
                        @Override
                        public void report(String s) {
                            appendStatus(s);
                        }
                    });
                    appendStatus("退出码: " + rc + "\n");
                    if (rc == 0) {
                        appendStatus("完成：SELinux 应为 Permissive（宽容）模式。\n重启后需再次运行。\n");
                    }
                } catch (Throwable t) {
                    appendStatus("异常: " + Log.getStackTraceString(t) + "\n");
                } finally {
                    final int finalRc = rc;
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            running = false;
                            if (isFinishing() || isDestroyed()) return;
                            button.setEnabled(true);
                            button.setText(finalRc == 0 ? "再次执行" : "重试越狱");
                        }
                    });
                }
            }
        }, "dfroot32").start();
    }

    private void appendStatus(String text) {
        String trimmed = text.trim();
        if (!trimmed.isEmpty()) {
            Log.i(TAG, trimmed);
        }
        final String chunk = text;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (isFinishing() || isDestroyed()) return;
                status.append(chunk);
                scrollView.post(new Runnable() {
                    @Override
                    public void run() {
                        scrollView.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        });
    }
}
