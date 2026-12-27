package com.vidyaavidya.app;

import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.graphics.Color;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.webkit.WebSettings;
import android.webkit.WebViewClient;
import android.webkit.WebResourceRequest;
import android.webkit.ValueCallback;
import android.content.Intent;
import android.net.Uri;

public class MainActivity extends Activity {
    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private static final int FILE_CHOOSER_REQUEST = 1001;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window window=getWindow();
        window.setStatusBarColor(Color.WHITE);
        window.setNavigationBarColor(Color.WHITE);
        window.getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        FrameLayout root=new FrameLayout(this);
        root.setBackgroundColor(Color.rgb(245,247,251));
        webView=new WebView(this);
        webView.setBackgroundColor(Color.rgb(245,247,251));
        root.addView(webView,new FrameLayout.LayoutParams(-1,-1));
        setContentView(root);
        root.setOnApplyWindowInsetsListener((view,insets)->{
            int left,top,right,bottom;
            if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.R){
                android.graphics.Insets bars=insets.getInsets(WindowInsets.Type.systemBars());
                left=bars.left;top=bars.top;right=bars.right;bottom=bars.bottom;
            }else{
                left=insets.getSystemWindowInsetLeft();top=insets.getSystemWindowInsetTop();
                right=insets.getSystemWindowInsetRight();bottom=insets.getSystemWindowInsetBottom();
            }
            FrameLayout.LayoutParams p=(FrameLayout.LayoutParams)webView.getLayoutParams();
            p.setMargins(left,top,right,bottom);webView.setLayoutParams(p);return insets;
        });
        WebSettings settings=webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(true);
        webView.setWebChromeClient(new WebChromeClient(){
            @Override
            public boolean onShowFileChooser(WebView view,ValueCallback<Uri[]> callback,FileChooserParams params){
                if(filePathCallback!=null)filePathCallback.onReceiveValue(null);
                filePathCallback=callback;
                Intent intent=params.createIntent();
                try{startActivityForResult(intent,FILE_CHOOSER_REQUEST);}
                catch(Exception e){filePathCallback=null;return false;}
                return true;
            }
        });
        webView.setWebViewClient(new WebViewClient(){
            private boolean external(String url){
                Uri uri=Uri.parse(url);
                if("http".equals(uri.getScheme())||"https".equals(uri.getScheme())){
                    if(uri.getHost()!=null && (uri.getHost().equals("docs.google.com")||uri.getHost().equals("drive.google.com"))){
                        startActivity(new Intent(Intent.ACTION_VIEW,uri));return true;
                    }
                    return false;
                }
                return false;
            }
            @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest request){return external(request.getUrl().toString());}
            @Override public boolean shouldOverrideUrlLoading(WebView view,String url){return external(url);}
        });
        webView.loadUrl("file:///android_asset/index.html");
    }

    @Override
    protected void onActivityResult(int requestCode,int resultCode,Intent data){
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode==FILE_CHOOSER_REQUEST && filePathCallback!=null){
            Uri[] results=WebChromeClient.FileChooserParams.parseResult(resultCode,data);
            filePathCallback.onReceiveValue(results);
            filePathCallback=null;
        }
    }
    @Override public void onBackPressed(){if(webView!=null&&webView.canGoBack())webView.goBack();else super.onBackPressed();}
}